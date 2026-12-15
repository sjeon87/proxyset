#!/usr/bin/env bash
# proxyset - Cross-platform HTTP/HTTPS proxy and custom/self-signed CA certificate manager (Unix: macOS, Linux, WSL)
# Compatible with Bash 3.2+ (macOS default /bin/bash) as well as Bash 4/5.

set -u
set -o pipefail

PROXYSET_VERSION="0.1.0"
PROXYSET_HOME="${PROXYSET_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/proxyset}"

# Global runtime flags
DRY_RUN=0
ASSUME_YES=0
QUIET=0
VERBOSE=0
NO_COLOR=0
NO_OS_CERT=0
SYSTEM_WIDE=0
JAVA_SYSTEM_CACERTS=0
RESTART_DOCKER=0
PURGE_CERTS=0
OFFLINE_MODE=0
CERT_ALL=0
CERT_FORCE=0

# OS detection
OS_TYPE="unknown"
IS_WSL=0
case "$(uname -s 2>/dev/null || echo unknown)" in
  Darwin*) OS_TYPE="darwin" ;;
  Linux*)
    OS_TYPE="linux"
    if [ -r /proc/version ] && grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
      IS_WSL=1
    fi
    ;;
esac

# Temp files tracking for cleanup
PROXYSET_TMP_LIST=""
cleanup_tmp() {
  if [ -n "$PROXYSET_TMP_LIST" ]; then
    local p
    while IFS= read -r p; do
      [ -n "$p" ] && rm -rf "$p" 2>/dev/null || true
    done <<EOF
$PROXYSET_TMP_LIST
EOF
  fi
}
trap cleanup_tmp EXIT

make_temp_file() {
  local f
  f=$(mktemp "${TMPDIR:-/tmp}/proxyset.XXXXXX") || die "Failed to create temporary file"
  PROXYSET_TMP_LIST="${PROXYSET_TMP_LIST}${PROXYSET_TMP_LIST:+$'\n'}${f}"
  printf '%s' "$f"
}

make_temp_dir() {
  local d
  d=$(mktemp -d "${TMPDIR:-/tmp}/proxyset.dir.XXXXXX") || die "Failed to create temporary directory"
  PROXYSET_TMP_LIST="${PROXYSET_TMP_LIST}${PROXYSET_TMP_LIST:+$'\n'}${d}"
  printf '%s' "$d"
}

# ------------------------------------------------------------------------------
# Logging & Output
# ------------------------------------------------------------------------------
use_color() {
  [ "$NO_COLOR" -eq 0 ] && [ -z "${NO_COLOR:-}" ] && [ -t 1 ]
}

color_wrap() {
  local code="$1"
  shift
  if use_color; then
    printf '\033[%sm%s\033[0m' "$code" "$*"
  else
    printf '%s' "$*"
  fi
}

log_info() {
  [ "$QUIET" -eq 1 ] && return 0
  printf '%s %s\n' "$(color_wrap '36' '[INFO]')" "$*"
}

log_ok() {
  [ "$QUIET" -eq 1 ] && return 0
  printf '%s %s\n' "$(color_wrap '32' '[OK]')" "$*"
}

log_warn() {
  printf '%s %s\n' "$(color_wrap '33' '[WARN]')" "$*" >&2
}

log_err() {
  printf '%s %s\n' "$(color_wrap '31' '[ERR]')" "$*" >&2
}

log_debug() {
  [ "$VERBOSE" -eq 1 ] && printf '%s %s\n' "$(color_wrap '90' '[DEBUG]')" "$*" >&2 || true
}

log_dry() {
  printf '%s %s\n' "$(color_wrap '35' '[DRY-RUN]')" "$*"
}

die() {
  log_err "$*"
  exit 1
}

confirm_prompt() {
  local prompt="$1"
  local default_ans="${2:-N}"
  if [ "$ASSUME_YES" -eq 1 ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    [ "$default_ans" = "Y" ] && return 0 || return 1
  fi
  local reply=""
  printf '%s ' "$prompt" >&2
  IFS= read -r reply || reply=""
  [ -z "$reply" ] && reply="$default_ans"
  case "$reply" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# ------------------------------------------------------------------------------
# String, Path & Safe File Helpers
# ------------------------------------------------------------------------------
trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

to_upper() {
  printf '%s' "$1" | tr '[:lower:]' '[:upper:]'
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

ensure_dirs() {
  [ "$DRY_RUN" -eq 1 ] && return 0
  mkdir -p \
    "$PROXYSET_HOME/profiles" \
    "$PROXYSET_HOME/certs" \
    "$PROXYSET_HOME/backups/baseline" \
    "$PROXYSET_HOME/state"
}

validate_profile_name() {
  local name="$1"
  if [ -z "$name" ]; then
    die "Profile name cannot be empty"
  fi
  case "$name" in
    *[!A-Za-z0-9._-]*)
      die "Invalid profile name '$name'. Allowed characters: A-Z, a-z, 0-9, ., _, -"
      ;;
  esac
  case "$name" in
    .|..|*..*)
      if [ "$name" = "." ] || [ "$name" = ".." ]; then
        die "Invalid profile name '$name'"
      fi
      ;;
  esac
}

# Escape value for safe double-quoted KEY="VALUE" storage
escape_conf_val() {
  local v="$1"
  v="${v//\\/\\\\}"
  v="${v//\"/\\\"}"
  v="${v//$'\n'/ }"
  v="${v//$'\r'/}"
  printf '%s' "$v"
}

unescape_conf_val() {
  local v="$1"
  # Strip outer matching quotes
  case "$v" in
    \"*\")
      v="${v#\"}"
      v="${v%\"}"
      v="${v//\\\"/\"}"
      v="${v//\\\\/\\}"
      ;;
    \'*\')
      v="${v#\'}"
      v="${v%\'}"
      ;;
  esac
  printf '%s' "$v"
}

write_file_atomic() {
  local target="$1"
  local src_tmp="$2"
  local mode="${3:-}"
  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would write file: $target"
    return 0
  fi
  mkdir -p "$(dirname "$target")"
  if [ -n "$mode" ]; then
    chmod "$mode" "$src_tmp" 2>/dev/null || true
  fi
  mv "$src_tmp" "$target"
}

# Upsert or remove a `# >>> proxyset >>>` ... `# <<< proxyset <<<` block
update_managed_block() {
  local target="$1"
  local block_content="$2" # empty string removes the block
  local begin_marker="# >>> proxyset >>>"
  local end_marker="# <<< proxyset <<<"

  if [ "$DRY_RUN" -eq 1 ]; then
    if [ -n "$block_content" ]; then
      log_dry "Would update managed proxyset block in $target"
    else
      log_dry "Would remove managed proxyset block from $target"
    fi
    return 0
  fi

  local out_tmp
  out_tmp=$(make_temp_file)

  if [ -f "$target" ]; then
    awk -v bm="$begin_marker" -v em="$end_marker" '
      $0 == bm { in_block=1; next }
      $0 == em { in_block=0; next }
      !in_block { print }
    ' "$target" > "$out_tmp"
  else
    : > "$out_tmp"
  fi

  if [ -n "$block_content" ]; then
    # Ensure trailing newline before appending block if file non-empty
    if [ -s "$out_tmp" ]; then
      local last_char
      last_char=$(tail -c 1 "$out_tmp" 2>/dev/null || echo "")
      [ -n "$last_char" ] && printf '\n' >> "$out_tmp"
    fi
    printf '%s\n%s\n%s\n' "$begin_marker" "$block_content" "$end_marker" >> "$out_tmp"
    write_file_atomic "$target" "$out_tmp"
  else
    # Trim trailing blank lines if we removed the block
    local cleaned_tmp
    cleaned_tmp=$(make_temp_file)
    awk 'NF{p=NR} {lines[NR]=$0} END{for(i=1;i<=p;i++) print lines[i]}' "$out_tmp" > "$cleaned_tmp"
    if [ ! -s "$cleaned_tmp" ] && [ -f "$target" ]; then
      # Keep empty file or let caller delete if created by proxyset
      : > "$cleaned_tmp"
    fi
    write_file_atomic "$target" "$cleaned_tmp"
  fi
}

# ------------------------------------------------------------------------------
# Proxy URL Normalization, Parsing & Masking
# ------------------------------------------------------------------------------
normalize_proxy_url() {
  local raw
  raw=$(trim "$1")
  [ -z "$raw" ] && return 0
  # Strip trailing slashes
  while [ "${raw%/}" != "$raw" ]; do
    raw="${raw%/}"
  done
  case "$raw" in
    *://*) printf '%s' "$raw" ;;
    *)     printf 'http://%s' "$raw" ;;
  esac
}

# Parses URL into PARSED_SCHEME, PARSED_USER, PARSED_PASS, PARSED_HOST, PARSED_PORT, PARSED_HOST_BRACKETED
parse_proxy_url() {
  local url
  url=$(normalize_proxy_url "$1")
  PARSED_SCHEME=""
  PARSED_USER=""
  PARSED_PASS=""
  PARSED_HOST=""
  PARSED_PORT=""
  PARSED_HOST_BRACKETED=""
  [ -z "$url" ] && return 1

  PARSED_SCHEME="${url%%://*}"
  local rest="${url#*://}"
  # Strip path/query if any
  rest="${rest%%/*}"
  rest="${rest%%\?*}"

  local auth=""
  local hostport="$rest"
  case "$rest" in
    *@*)
      auth="${rest%@*}"
      hostport="${rest##*@}"
      ;;
  esac

  if [ -n "$auth" ]; then
    case "$auth" in
      *:*)
        PARSED_USER="${auth%%:*}"
        PARSED_PASS="${auth#*:}"
        ;;
      *)
        PARSED_USER="$auth"
        PARSED_PASS=""
        ;;
    esac
  fi

  case "$hostport" in
    \[*\]:*)
      PARSED_HOST="${hostport#\[}"
      PARSED_HOST="${PARSED_HOST%%\]*}"
      PARSED_PORT="${hostport##*\]:}"
      PARSED_HOST_BRACKETED="[${PARSED_HOST}]"
      ;;
    \[*\])
      PARSED_HOST="${hostport#\[}"
      PARSED_HOST="${PARSED_HOST%\]}"
      PARSED_HOST_BRACKETED="[${PARSED_HOST}]"
      ;;
    *:*)
      # Check if multiple colons (unbracketed IPv6)
      local no_first="${hostport#*:}"
      case "$no_first" in
        *:*)
          PARSED_HOST="$hostport"
          PARSED_HOST_BRACKETED="[${hostport}]"
          ;;
        *)
          PARSED_HOST="${hostport%%:*}"
          PARSED_PORT="${hostport#*:}"
          PARSED_HOST_BRACKETED="$PARSED_HOST"
          ;;
      esac
      ;;
    *)
      PARSED_HOST="$hostport"
      PARSED_HOST_BRACKETED="$hostport"
      ;;
  esac

  if [ -z "$PARSED_PORT" ]; then
    case "$(to_lower "$PARSED_SCHEME")" in
      https) PARSED_PORT="443" ;;
      socks*|socks5h) PARSED_PORT="1080" ;;
      *) PARSED_PORT="8080" ;;
    esac
  fi
  return 0
}

mask_proxy_url() {
  local raw="$1"
  [ -z "$raw" ] && { printf '%s' ""; return 0; }
  local norm
  norm=$(normalize_proxy_url "$raw")
  if ! parse_proxy_url "$norm"; then
    printf '%s' "$raw"
    return 0
  fi
  if [ -n "$PARSED_PASS" ]; then
    printf '%s://%s:****@%s:%s' "$PARSED_SCHEME" "$PARSED_USER" "$PARSED_HOST_BRACKETED" "$PARSED_PORT"
  elif [ -n "$PARSED_USER" ]; then
    printf '%s://%s@%s:%s' "$PARSED_SCHEME" "$PARSED_USER" "$PARSED_HOST_BRACKETED" "$PARSED_PORT"
  else
    printf '%s' "$norm"
  fi
}

is_ip_literal() {
  local h="$1"
  # IPv4 check
  if printf '%s' "$h" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
    return 0
  fi
  # IPv6 check (contains colon)
  case "$h" in
    *:*) return 0 ;;
  esac
  return 1
}

# ------------------------------------------------------------------------------
# Profile Management (Allowlisted Line-by-Line Parser, Zero Eval)
# ------------------------------------------------------------------------------
reset_profile_vars() {
  PROF_NAME=""
  PROF_HTTP_PROXY=""
  PROF_HTTPS_PROXY=""
  PROF_ALL_PROXY=""
  PROF_NO_PROXY="localhost,127.0.0.1,::1"
  PROF_CERT_FILES=""
  PROF_CERT_EXTRACT_URL=""
  PROF_CERT_EXTRACT_PROXY=""
  PROF_TARGETS="all"
  PROF_NETWORK_SERVICE="auto"
  PROF_DETECT_SSIDS=""
  PROF_DETECT_GATEWAYS=""
  PROF_DETECT_DNS_SUFFIXES=""
  PROF_DETECT_PROXY_REACHABLE="false"
  PROF_DETECT_PRIORITY="50"
  PROF_GOPROXY=""
  PROF_GOPRIVATE=""
}

profile_path() {
  printf '%s/profiles/%s.conf' "$PROXYSET_HOME" "$1"
}

load_profile() {
  local name="$1"
  validate_profile_name "$name"
  local pfile
  pfile=$(profile_path "$name")
  [ -f "$pfile" ] || die "Profile '$name' not found at $pfile"

  reset_profile_vars
  PROF_NAME="$name"

  local line key raw_val val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    local trimmed
    trimmed=$(trim "$line")
    [ -z "$trimmed" ] && continue
    case "$trimmed" in
      \#*) continue ;;
    esac
    case "$trimmed" in
      *=*)
        key=$(trim "${trimmed%%=*}")
        raw_val=$(trim "${trimmed#*=}")
        val=$(unescape_conf_val "$raw_val")
        case "$key" in
          PROFILE_NAME)            PROF_NAME="$val" ;;
          HTTP_PROXY)              PROF_HTTP_PROXY=$(normalize_proxy_url "$val") ;;
          HTTPS_PROXY)             PROF_HTTPS_PROXY=$(normalize_proxy_url "$val") ;;
          ALL_PROXY)               PROF_ALL_PROXY=$(normalize_proxy_url "$val") ;;
          NO_PROXY)                PROF_NO_PROXY="$val" ;;
          CERT_FILES)              PROF_CERT_FILES="$val" ;;
          CERT_EXTRACT_URL)        PROF_CERT_EXTRACT_URL="$val" ;;
          CERT_EXTRACT_PROXY)      PROF_CERT_EXTRACT_PROXY=$(normalize_proxy_url "$val") ;;
          TARGETS)                 PROF_TARGETS="${val:-all}" ;;
          NETWORK_SERVICE)         PROF_NETWORK_SERVICE="${val:-auto}" ;;
          DETECT_SSIDS)            PROF_DETECT_SSIDS="$val" ;;
          DETECT_GATEWAYS)         PROF_DETECT_GATEWAYS="$val" ;;
          DETECT_DNS_SUFFIXES)     PROF_DETECT_DNS_SUFFIXES="$val" ;;
          DETECT_PROXY_REACHABLE)  PROF_DETECT_PROXY_REACHABLE="${val:-false}" ;;
          DETECT_PRIORITY)         PROF_DETECT_PRIORITY="${val:-50}" ;;
          GOPROXY)                 PROF_GOPROXY="$val" ;;
          GOPRIVATE)               PROF_GOPRIVATE="$val" ;;
          *)
            log_debug "Ignoring unknown config key '$key' in $pfile"
            ;;
        esac
        ;;
    esac
  done < "$pfile"
}

save_profile_vars() {
  local name="$1"
  validate_profile_name "$name"
  ensure_dirs
  local pfile
  pfile=$(profile_path "$name")
  local tmp
  tmp=$(make_temp_file)
  cat > "$tmp" <<EOF
# proxyset profile: $name
PROFILE_NAME="$(escape_conf_val "${PROF_NAME:-$name}")"
HTTP_PROXY="$(escape_conf_val "$PROF_HTTP_PROXY")"
HTTPS_PROXY="$(escape_conf_val "$PROF_HTTPS_PROXY")"
ALL_PROXY="$(escape_conf_val "$PROF_ALL_PROXY")"
NO_PROXY="$(escape_conf_val "$PROF_NO_PROXY")"
CERT_FILES="$(escape_conf_val "$PROF_CERT_FILES")"
CERT_EXTRACT_URL="$(escape_conf_val "$PROF_CERT_EXTRACT_URL")"
CERT_EXTRACT_PROXY="$(escape_conf_val "$PROF_CERT_EXTRACT_PROXY")"
TARGETS="$(escape_conf_val "${PROF_TARGETS:-all}")"
NETWORK_SERVICE="$(escape_conf_val "${PROF_NETWORK_SERVICE:-auto}")"
DETECT_SSIDS="$(escape_conf_val "$PROF_DETECT_SSIDS")"
DETECT_GATEWAYS="$(escape_conf_val "$PROF_DETECT_GATEWAYS")"
DETECT_DNS_SUFFIXES="$(escape_conf_val "$PROF_DETECT_DNS_SUFFIXES")"
DETECT_PROXY_REACHABLE="$(escape_conf_val "${PROF_DETECT_PROXY_REACHABLE:-false}")"
DETECT_PRIORITY="$(escape_conf_val "${PROF_DETECT_PRIORITY:-50}")"
GOPROXY="$(escape_conf_val "$PROF_GOPROXY")"
GOPRIVATE="$(escape_conf_val "$PROF_GOPRIVATE")"
EOF
  write_file_atomic "$pfile" "$tmp" "600"
}

list_profile_names() {
  local dir="$PROXYSET_HOME/profiles"
  [ -d "$dir" ] || return 0
  local f base
  for f in "$dir"/*.conf; do
    [ -e "$f" ] || continue
    base=$(basename "$f" .conf)
    printf '%s\n' "$base"
  done
}

resolve_default_profile_name() {
  if [ -f "$(profile_path default)" ]; then
    printf '%s' "default"
    return 0
  fi
  local names count first=""
  count=0
  while IFS= read -r names; do
    [ -z "$names" ] && continue
    [ -z "$first" ] && first="$names"
    count=$((count + 1))
  done <<EOF
$(list_profile_names)
EOF
  if [ "$count" -eq 1 ]; then
    printf '%s' "$first"
    return 0
  fi
  return 1
}

# ------------------------------------------------------------------------------
# State Management
# ------------------------------------------------------------------------------
STATE_ACTIVE_PROFILE=""
STATE_APPLIED_AT=""
STATE_APPLIED_TARGETS=""
STATE_OS_CERT_SHAS=""
STATE_OS_CERT_KEYCHAIN=""
STATE_OS_CERT_LINUX_FILES=""
STATE_MACOS_SERVICES=""

state_file_path() {
  printf '%s/state/active.conf' "$PROXYSET_HOME"
}

reset_state_vars() {
  STATE_ACTIVE_PROFILE=""
  STATE_APPLIED_AT=""
  STATE_APPLIED_TARGETS=""
  STATE_OS_CERT_SHAS=""
  STATE_OS_CERT_KEYCHAIN=""
  STATE_OS_CERT_LINUX_FILES=""
  STATE_MACOS_SERVICES=""
}

load_state() {
  reset_state_vars
  local sfile
  sfile=$(state_file_path)
  [ -f "$sfile" ] || return 0
  local line key raw_val val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    local trimmed
    trimmed=$(trim "$line")
    [ -z "$trimmed" ] && continue
    case "$trimmed" in
      \#*) continue ;;
      *=*)
        key=$(trim "${trimmed%%=*}")
        raw_val=$(trim "${trimmed#*=}")
        val=$(unescape_conf_val "$raw_val")
        case "$key" in
          ACTIVE_PROFILE)       STATE_ACTIVE_PROFILE="$val" ;;
          APPLIED_AT)           STATE_APPLIED_AT="$val" ;;
          APPLIED_TARGETS)      STATE_APPLIED_TARGETS="$val" ;;
          OS_CERT_SHAS)         STATE_OS_CERT_SHAS="$val" ;;
          OS_CERT_KEYCHAIN)     STATE_OS_CERT_KEYCHAIN="$val" ;;
          OS_CERT_LINUX_FILES)  STATE_OS_CERT_LINUX_FILES="$val" ;;
          MACOS_SERVICES)       STATE_MACOS_SERVICES="$val" ;;
        esac
        ;;
    esac
  done < "$sfile"
}

save_state() {
  ensure_dirs
  local sfile
  sfile=$(state_file_path)
  local tmp
  tmp=$(make_temp_file)
  cat > "$tmp" <<EOF
ACTIVE_PROFILE="$(escape_conf_val "$STATE_ACTIVE_PROFILE")"
APPLIED_AT="$(escape_conf_val "$STATE_APPLIED_AT")"
APPLIED_TARGETS="$(escape_conf_val "$STATE_APPLIED_TARGETS")"
OS_CERT_SHAS="$(escape_conf_val "$STATE_OS_CERT_SHAS")"
OS_CERT_KEYCHAIN="$(escape_conf_val "$STATE_OS_CERT_KEYCHAIN")"
OS_CERT_LINUX_FILES="$(escape_conf_val "$STATE_OS_CERT_LINUX_FILES")"
MACOS_SERVICES="$(escape_conf_val "$STATE_MACOS_SERVICES")"
EOF
  write_file_atomic "$sfile" "$tmp" "600"
}

# ------------------------------------------------------------------------------
# Certificate Engine (OpenSSL + Python helper for authenticated/tunnel extraction)
# ------------------------------------------------------------------------------
cert_dir_for() {
  printf '%s/certs/%s' "$PROXYSET_HOME" "$1"
}

cert_sha256() {
  local pem="$1"
  openssl x509 -in "$pem" -noout -fingerprint -sha256 2>/dev/null \
    | sed 's/^.*=//;s/://g' \
    | tr '[:upper:]' '[:lower:]'
}

cert_sha256_upper() {
  cert_sha256 "$1" | tr '[:lower:]' '[:upper:]'
}

cert_subject() {
  openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject=//' | sed 's/^ *//'
}

cert_issuer() {
  openssl x509 -in "$1" -noout -issuer 2>/dev/null | sed 's/^issuer=//' | sed 's/^ *//'
}

cert_enddate() {
  openssl x509 -in "$1" -noout -enddate 2>/dev/null | sed 's/^notAfter=//'
}

cert_is_ca() {
  local txt
  txt=$(openssl x509 -in "$1" -noout -text 2>/dev/null) || return 1
  if printf '%s' "$txt" | grep -q 'CA:TRUE'; then
    return 0
  fi
  return 1
}

cert_is_self_signed() {
  local subj iss
  subj=$(cert_subject "$1")
  iss=$(cert_issuer "$1")
  [ -n "$subj" ] && [ "$subj" = "$iss" ]
}

# Returns days remaining (negative if expired), prints integer
cert_days_remaining() {
  local pem="$1"
  local end_str
  end_str=$(cert_enddate "$pem")
  [ -z "$end_str" ] && return 1
  if has_cmd python3; then
    python3 - "$end_str" <<'PYEOF' 2>/dev/null
import sys, datetime
s = " ".join(sys.argv[1].split())
for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
    try:
        dt = datetime.datetime.strptime(s, fmt)
        now = datetime.datetime.utcnow()
        print(int((dt - now).total_seconds() // 86400))
        sys.exit(0)
    except ValueError:
        pass
sys.exit(1)
PYEOF
    return $?
  fi
  if openssl x509 -in "$pem" -noout -checkend 0 >/dev/null 2>&1; then
    if openssl x509 -in "$pem" -noout -checkend 2592000 >/dev/null 2>&1; then
      printf '999'
    else
      printf '15'
    fi
  else
    printf '-1'
  fi
}

find_base_ca_bundle() {
  if [ "$OS_TYPE" = "darwin" ]; then
    if [ -f /etc/ssl/cert.pem ]; then
      printf '%s' "/etc/ssl/cert.pem"
      return 0
    fi
  fi
  local p
  for p in \
    /etc/ssl/certs/ca-certificates.crt \
    /etc/pki/tls/certs/ca-bundle.crt \
    /etc/ssl/ca-bundle.pem \
    /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem \
    /etc/ssl/cert.pem; do
    if [ -f "$p" ]; then
      printf '%s' "$p"
      return 0
    fi
  done
  if has_cmd python3; then
    local py_cert
    py_cert=$(python3 -c "import certifi; print(certifi.where())" 2>/dev/null || true)
    if [ -n "$py_cert" ] && [ -f "$py_cert" ]; then
      printf '%s' "$py_cert"
      return 0
    fi
  fi
  return 1
}

# Import a cert file (PEM, multi-PEM, DER) or directory into profile's certs/<profile>/source/
import_cert_path_to_profile() {
  local profile="$1"
  local input_path="$2"
  local src_dir
  src_dir="$(cert_dir_for "$profile")/source"
  [ "$DRY_RUN" -eq 0 ] && mkdir -p "$src_dir"

  if [ -d "$input_path" ]; then
    local f count=0
    for f in "$input_path"/*.pem "$input_path"/*.crt "$input_path"/*.cer "$input_path"/*.der; do
      [ -e "$f" ] || continue
      import_cert_path_to_profile "$profile" "$f"
      count=$((count + 1))
    done
    [ "$count" -eq 0 ] && log_warn "No certificate files (*.pem/*.crt/*.cer/*.der) found in directory: $input_path"
    return 0
  fi

  [ -f "$input_path" ] || die "Certificate file not found: $input_path"

  local work_dir
  work_dir=$(make_temp_dir)
  local norm_tmp
  norm_tmp="$work_dir/input.tmp"

  if grep -q -- "-----BEGIN CERTIFICATE-----" "$input_path" 2>/dev/null; then
    # Normalize CRLF -> LF and split multi-cert PEM bundle
    tr -d '\r' < "$input_path" > "$norm_tmp"
    awk -v outdir="$work_dir" '
      /-----BEGIN CERTIFICATE-----/ { in_cert=1; idx++; f=sprintf("%s/cert_%03d.pem", outdir, idx) }
      in_cert { print > f }
      /-----END CERTIFICATE-----/ { in_cert=0; close(f) }
    ' "$norm_tmp"
  else
    # Try DER format
    if ! openssl x509 -inform DER -in "$input_path" -outform PEM -out "$work_dir/cert_001.pem" 2>/dev/null; then
      die "Unsupported or invalid certificate format: $input_path"
    fi
  fi

  local c imported=0
  for c in "$work_dir"/cert_*.pem; do
    [ -e "$c" ] || continue
    if ! openssl x509 -in "$c" -noout >/dev/null 2>&1; then
      log_warn "Skipping invalid certificate block in $input_path"
      continue
    fi
    local sha
    sha=$(cert_sha256 "$c")
    local dest="$src_dir/${sha}.pem"
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would import certificate ($sha) from $input_path -> $dest"
    else
      cp "$c" "$dest"
      chmod 644 "$dest"
      log_ok "Imported cert $(cert_subject "$dest") [sha256:${sha:0:12}...]"
    fi
    imported=$((imported + 1))
  done
  [ "$imported" -gt 0 ] || die "No valid X.509 certificates extracted from $input_path"
}

find_java_home() {
  if [ -n "${JAVA_HOME:-}" ] && [ -d "$JAVA_HOME" ]; then
    printf '%s' "$JAVA_HOME"
    return 0
  fi
  if has_cmd java; then
    local jh
    jh=$(java -XshowSettings:properties -version 2>&1 | awk '/^[[:space:]]*java\.home[[:space:]]*=/{print $3; exit}')
    if [ -n "$jh" ] && [ -d "$jh" ]; then
      printf '%s' "$jh"
      return 0
    fi
  fi
  return 1
}

find_system_java_cacerts() {
  local jh
  jh=$(find_java_home 2>/dev/null || true)
  [ -n "$jh" ] || return 1
  local p
  for p in "$jh/lib/security/cacerts" "$jh/jre/lib/security/cacerts"; do
    if [ -f "$p" ]; then
      printf '%s' "$p"
      return 0
    fi
  done
  return 1
}

rebuild_profile_certs() {
  local profile="$1"
  validate_profile_name "$profile"
  local cdir src_dir extra_pem bundle_pem
  cdir=$(cert_dir_for "$profile")
  src_dir="$cdir/source"
  extra_pem="$cdir/extra-ca.pem"
  bundle_pem="$cdir/ca-bundle.pem"

  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would rebuild certificate bundles in $cdir"
    return 0
  fi

  mkdir -p "$src_dir"
  local has_certs=0
  local tmp_extra
  tmp_extra=$(make_temp_file)
  : > "$tmp_extra"

  local f
  for f in "$src_dir"/*.pem; do
    [ -e "$f" ] || continue
    if openssl x509 -in "$f" -noout >/dev/null 2>&1; then
      tr -d '\r' < "$f" >> "$tmp_extra"
      # Ensure trailing newline
      printf '\n' >> "$tmp_extra"
      has_certs=1
    fi
  done

  if [ "$has_certs" -eq 0 ]; then
    rm -f "$extra_pem" "$bundle_pem" "$cdir/cacerts.jks"
    log_debug "No custom certs for profile '$profile'"
    return 0
  fi

  # Remove accidental blank lines while keeping clean PEM formatting
  local clean_extra
  clean_extra=$(make_temp_file)
  awk 'NF' "$tmp_extra" > "$clean_extra"
  write_file_atomic "$extra_pem" "$clean_extra" "644"

  # Build full ca-bundle.pem = base CA bundle (+ macOS System.keychain if applicable) + extra-ca.pem
  local tmp_bundle
  tmp_bundle=$(make_temp_file)
  : > "$tmp_bundle"
  local base_bundle
  base_bundle=$(find_base_ca_bundle 2>/dev/null || true)
  if [ -n "$base_bundle" ] && [ -f "$base_bundle" ]; then
    cat "$base_bundle" >> "$tmp_bundle"
    printf '\n' >> "$tmp_bundle"
  fi
  if [ "$OS_TYPE" = "darwin" ] && [ -f /Library/Keychains/System.keychain ] && has_cmd security; then
    local sys_kc_tmp
    sys_kc_tmp=$(make_temp_file)
    if security find-certificate -a -p /Library/Keychains/System.keychain > "$sys_kc_tmp" 2>/dev/null && [ -s "$sys_kc_tmp" ]; then
      cat "$sys_kc_tmp" >> "$tmp_bundle"
      printf '\n' >> "$tmp_bundle"
    fi
  fi
  cat "$extra_pem" >> "$tmp_bundle"
  write_file_atomic "$bundle_pem" "$tmp_bundle" "644"
  log_ok "Rebuilt certs: $extra_pem and $bundle_pem"

  # Build user-space Java cacerts.jks if keytool exists
  if has_cmd keytool; then
    local sys_cacerts
    sys_cacerts=$(find_system_java_cacerts 2>/dev/null || true)
    if [ -n "$sys_cacerts" ] && [ -r "$sys_cacerts" ]; then
      local jks_tmp="$cdir/cacerts.jks.tmp"
      cp "$sys_cacerts" "$jks_tmp"
      chmod 644 "$jks_tmp"
      local idx=0
      for f in "$src_dir"/*.pem; do
        [ -e "$f" ] || continue
        idx=$((idx + 1))
        local alias_name="proxyset-${profile}-${idx}"
        keytool -delete -alias "$alias_name" -keystore "$jks_tmp" -storepass changeit >/dev/null 2>&1 || true
        keytool -importcert -noprompt -trustcacerts -alias "$alias_name" -file "$f" -keystore "$jks_tmp" -storepass changeit >/dev/null 2>&1 || true
      done
      mv "$jks_tmp" "$cdir/cacerts.jks"
      log_ok "Rebuilt Java truststore copy: $cdir/cacerts.jks"
    fi
  fi
}

# Fetch full PEM chain using openssl s_client (with Python CONNECT tunnel fallback when proxy auth or old OpenSSL)
fetch_tls_chain_to_file() {
  local target_url="$1"
  local proxy_url="$2"
  local out_chain="$3"

  local target_no_scheme="${target_url#https://}"
  target_no_scheme="${target_no_scheme#http://}"
  local target_hostport="${target_no_scheme%%/*}"
  local thost="" tport="443"
  case "$target_hostport" in
    \[*\]:*)
      thost="${target_hostport#\[}"
      thost="${thost%%\]*}"
      tport="${target_hostport##*\]:}"
      ;;
    \[*\])
      thost="${target_hostport#\[}"
      thost="${thost%\]}"
      ;;
    *:*)
      thost="${target_hostport%%:*}"
      tport="${target_hostport#*:}"
      ;;
    *)
      thost="$target_hostport"
      ;;
  esac

  local sni_args=""
  if ! is_ip_literal "$thost"; then
    sni_args="-servername $thost"
  fi

  local raw_out
  raw_out=$(make_temp_file)

  if [ -z "$proxy_url" ]; then
    log_debug "Connecting directly via openssl s_client to ${thost}:${tport}"
    # shellcheck disable=SC2086
    if has_cmd python3; then
      python3 - "$thost" "$tport" "$sni_args" "$raw_out" <<'PYEOF'
import subprocess, sys
host, port, sni, out_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
cmd = ["openssl", "s_client", "-showcerts", "-connect", f"{host}:{port}"]
if sni:
    cmd += sni.split()
try:
    p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    with open(out_path, "wb") as f:
        f.write(p.stdout)
except Exception as e:
    sys.stderr.write(str(e) + "\n")
    sys.exit(1)
PYEOF
    else
      # shellcheck disable=SC2086
      openssl s_client -showcerts $sni_args -connect "${thost}:${tport}" </dev/null > "$raw_out" 2>/dev/null || true
    fi
  else
    parse_proxy_url "$proxy_url" || die "Invalid proxy URL: $proxy_url"
    local use_tunnel=0
    if [ -n "$PARSED_USER" ] || [ -n "$PARSED_PASS" ]; then
      use_tunnel=1
    elif ! openssl s_client -help 2>&1 | grep -q -- "-proxy"; then
      use_tunnel=1
    fi

    if [ "$use_tunnel" -eq 0 ]; then
      log_debug "Connecting via openssl s_client -proxy ${PARSED_HOST_BRACKETED}:${PARSED_PORT} to ${thost}:${tport}"
      if has_cmd python3; then
        python3 - "$PARSED_HOST_BRACKETED" "$PARSED_PORT" "$thost" "$tport" "$sni_args" "$raw_out" <<'PYEOF'
import subprocess, sys
phost, pport, thost, tport, sni, out_path = sys.argv[1:]
cmd = ["openssl", "s_client", "-showcerts", "-proxy", f"{phost}:{pport}", "-connect", f"{thost}:{tport}"]
if sni:
    cmd += sni.split()
try:
    p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    with open(out_path, "wb") as f:
        f.write(p.stdout)
except Exception as e:
    sys.stderr.write(str(e) + "\n")
    sys.exit(1)
PYEOF
      else
        # shellcheck disable=SC2086
        openssl s_client -showcerts -proxy "${PARSED_HOST_BRACKETED}:${PARSED_PORT}" $sni_args -connect "${thost}:${tport}" </dev/null > "$raw_out" 2>/dev/null || true
      fi
    fi

    # Fallback or authenticated proxy: Python local HTTP CONNECT tunnel -> openssl s_client
    if [ "$use_tunnel" -eq 1 ] || ! grep -q -- "-----BEGIN CERTIFICATE-----" "$raw_out" 2>/dev/null; then
      has_cmd python3 || die "python3 is required for authenticated proxy / tunnel certificate extraction"
      log_debug "Using Python CONNECT tunnel via $(mask_proxy_url "$proxy_url") to ${thost}:${tport}"
      python3 - "$PARSED_HOST" "$PARSED_PORT" "$PARSED_USER" "$PARSED_PASS" "$thost" "$tport" "$sni_args" "$raw_out" <<'PYEOF'
import base64, socket, subprocess, sys, threading

phost, pport, puser, ppass, thost, tport, sni, out_path = sys.argv[1:]
pport_i = int(pport)
tport_i = int(tport)

def connect_upstream():
    s = socket.create_connection((phost, pport_i), timeout=10)
    target = f"[{thost}]:{tport_i}" if ":" in thost else f"{thost}:{tport_i}"
    req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if puser or ppass:
        tok = base64.b64encode(f"{puser}:{ppass}".encode("utf-8")).decode("ascii")
        req += f"Proxy-Authorization: Basic {tok}\r\n"
    req += "\r\n"
    s.sendall(req.encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("Proxy closed connection during CONNECT")
        buf += chunk
        if len(buf) > 65536:
            raise RuntimeError("Proxy response too large")
    status_line = buf.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
    parts = status_line.split()
    if len(parts) < 2 or not parts[1].startswith("2"):
        raise RuntimeError(f"Proxy CONNECT failed: {status_line}")
    head_end = buf.index(b"\r\n\r\n") + 4
    extra = buf[head_end:]
    return s, extra

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
srv.settimeout(15)
lport = srv.getsockname()[1]

def relay(src, dst):
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass

err_box = []
def bridge():
    try:
        cli, _ = srv.accept()
        up, extra = connect_upstream()
        if extra:
            cli.sendall(extra)
        t1 = threading.Thread(target=relay, args=(cli, up), daemon=True)
        t2 = threading.Thread(target=relay, args=(up, cli), daemon=True)
        t1.start(); t2.start()
        t1.join(timeout=12); t2.join(timeout=12)
        cli.close(); up.close()
    except Exception as e:
        err_box.append(str(e))
    finally:
        srv.close()

bt = threading.Thread(target=bridge, daemon=True)
bt.start()

cmd = ["openssl", "s_client", "-showcerts", "-connect", f"127.0.0.1:{lport}"]
if sni:
    cmd += sni.split()
p = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
bt.join(timeout=2)
with open(out_path, "wb") as f:
    f.write(p.stdout)
if err_box:
    sys.stderr.write("Tunnel error: " + "; ".join(err_box) + "\n")
    sys.exit(1)
PYEOF
    fi
  fi

  awk '
    /-----BEGIN CERTIFICATE-----/ { in_c=1 }
    in_c { print }
    /-----END CERTIFICATE-----/ { in_c=0 }
  ' "$raw_out" > "$out_chain"

  [ -s "$out_chain" ] || die "Failed to retrieve TLS certificate chain from $target_url"
}

cmd_cert_extract() {
  local proxy_url="" target_url="" out_file="" profile=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --proxy)   proxy_url=$(normalize_proxy_url "${2:-}"); shift 2 ;;
      --url)     target_url="${2:-}"; shift 2 ;;
      --out)     out_file="${2:-}"; shift 2 ;;
      --profile) profile="${2:-}"; shift 2 ;;
      --all)     CERT_ALL=1; shift ;;
      --force)   CERT_FORCE=1; shift ;;
      --yes|-y)  ASSUME_YES=1; shift ;;
      *)         die "Unknown option for cert extract: $1" ;;
    esac
  done

  if [ -n "$profile" ]; then
    validate_profile_name "$profile"
    if [ -f "$(profile_path "$profile")" ]; then
      load_profile "$profile"
      [ -z "$target_url" ] && target_url="$PROF_CERT_EXTRACT_URL"
      if [ -z "$proxy_url" ]; then
        proxy_url="${PROF_CERT_EXTRACT_PROXY:-${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}}"
      fi
    fi
  fi

  if [ -z "$target_url" ]; then
    if [ -n "$proxy_url" ]; then
      target_url="https://example.com"
    else
      die "Specify --url <https-url> (or --profile with CERT_EXTRACT_URL)"
    fi
  fi

  local chain_file work_dir
  work_dir=$(make_temp_dir)
  chain_file="$work_dir/chain.pem"

  log_info "Extracting TLS certificate chain from $target_url${proxy_url:+ via $(mask_proxy_url "$proxy_url")}..."
  fetch_tls_chain_to_file "$target_url" "$proxy_url" "$chain_file"

  awk -v outdir="$work_dir" '
    /-----BEGIN CERTIFICATE-----/ { in_c=1; idx++; f=sprintf("%s/c_%03d.pem", outdir, idx) }
    in_c { print > f }
    /-----END CERTIFICATE-----/ { in_c=0; close(f) }
  ' "$chain_file"

  local base_bundle
  base_bundle=$(find_base_ca_bundle 2>/dev/null || true)

  local selected="" c
  local any_ca=0
  for c in "$work_dir"/c_*.pem; do
    [ -e "$c" ] || continue
    if cert_is_ca "$c"; then
      any_ca=1
    fi
  done

  for c in "$work_dir"/c_*.pem; do
    [ -e "$c" ] || continue
    local include=0
    if [ "$CERT_ALL" -eq 1 ]; then
      if [ "$any_ca" -eq 1 ]; then
        cert_is_ca "$c" && include=1
      else
        include=1
      fi
    else
      if [ "$any_ca" -eq 1 ]; then
        if cert_is_ca "$c"; then
          if [ -n "$base_bundle" ] && openssl verify -CAfile "$base_bundle" "$c" >/dev/null 2>&1; then
            log_debug "Skipping already-trusted public CA: $(cert_subject "$c")"
          else
            include=1
          fi
        fi
      else
        # No CA:TRUE in chain -> check if leaf is self-signed or untrusted
        if cert_is_self_signed "$c" || [ "$CERT_FORCE" -eq 1 ]; then
          include=1
        elif [ -n "$base_bundle" ] && ! openssl verify -CAfile "$base_bundle" "$c" >/dev/null 2>&1; then
          include=1
        fi
      fi
    fi
    if [ "$include" -eq 1 ]; then
      selected="${selected}${selected:+$'\n'}${c}"
    fi
  done

  if [ -z "$selected" ]; then
    log_ok "Target TLS chain already appears trusted by system roots (use --all or --force to extract anyway)."
    return 0
  fi

  printf '\nDiscovered certificate(s) to trust:\n'
  local idx=0
  while IFS= read -r c; do
    [ -z "$c" ] && continue
    idx=$((idx + 1))
    local ca_flag="Leaf"
    cert_is_ca "$c" && ca_flag="CA:TRUE"
    printf '  [%d] Subject : %s\n' "$idx" "$(cert_subject "$c")"
    printf '      Issuer  : %s\n' "$(cert_issuer "$c")"
    printf '      Expires : %s (%s)\n' "$(cert_enddate "$c")" "$ca_flag"
    printf '      SHA-256 : %s\n' "$(cert_sha256 "$c")"
  done <<EOF
$selected
EOF

  if ! confirm_prompt "Trust and save these certificate(s)? [y/N]" "N"; then
    log_warn "Certificate extraction cancelled by user."
    return 1
  fi

  if [ -n "$out_file" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would write extracted certificates to $out_file"
    else
      local tmp_out
      tmp_out=$(make_temp_file)
      : > "$tmp_out"
      while IFS= read -r c; do
        [ -z "$c" ] && continue
        cat "$c" >> "$tmp_out"
        printf '\n' >> "$tmp_out"
      done <<EOF
$selected
EOF
      write_file_atomic "$out_file" "$tmp_out" "644"
      log_ok "Saved extracted certificates to $out_file"
    fi
  fi

  if [ -n "$profile" ]; then
    while IFS= read -r c; do
      [ -z "$c" ] && continue
      import_cert_path_to_profile "$profile" "$c"
    done <<EOF
$selected
EOF
    rebuild_profile_certs "$profile"
  fi
}

cmd_cert_export_os() {
  local profile="${1:-}"
  shift || true
  validate_profile_name "$profile"
  local pattern=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --match) pattern="${2:-}"; shift 2 ;;
      *) die "Unknown option for cert export-os: $1" ;;
    esac
  done
  [ -n "$pattern" ] || die "Specify --match <pattern> to filter OS certificates"

  local work_dir
  work_dir=$(make_temp_dir)
  local dump_pem="$work_dir/dump.pem"
  : > "$dump_pem"

  if [ "$OS_TYPE" = "darwin" ]; then
    security find-certificate -a -p /Library/Keychains/System.keychain "$HOME/Library/Keychains/login.keychain-db" > "$dump_pem" 2>/dev/null || true
  else
    local b
    b=$(find_base_ca_bundle 2>/dev/null || true)
    [ -n "$b" ] && cp "$b" "$dump_pem"
  fi

  awk -v outdir="$work_dir" '
    /-----BEGIN CERTIFICATE-----/ { in_c=1; idx++; f=sprintf("%s/os_%04d.pem", outdir, idx) }
    in_c { print > f }
    /-----END CERTIFICATE-----/ { in_c=0; close(f) }
  ' "$dump_pem"

  local matched=0 c subj iss
  for c in "$work_dir"/os_*.pem; do
    [ -e "$c" ] || continue
    subj=$(cert_subject "$c")
    iss=$(cert_issuer "$c")
    if printf '%s\n%s\n' "$subj" "$iss" | grep -qiE -- "$pattern" 2>/dev/null; then
      import_cert_path_to_profile "$profile" "$c"
      matched=$((matched + 1))
    fi
  done

  [ "$matched" -gt 0 ] || die "No OS certificates matched pattern '$pattern'"
  rebuild_profile_certs "$profile"
  log_ok "Exported $matched matching certificate(s) into profile '$profile'"
}

cmd_cert_list() {
  local profile="${1:-}"
  if [ -z "$profile" ]; then
    load_state
    profile="$STATE_ACTIVE_PROFILE"
    [ -z "$profile" ] && profile=$(resolve_default_profile_name 2>/dev/null || true)
  fi
  [ -n "$profile" ] || die "Specify a profile: proxyset cert list <profile>"
  validate_profile_name "$profile"
  local src_dir
  src_dir="$(cert_dir_for "$profile")/source"
  if [ ! -d "$src_dir" ]; then
    log_info "No certificates stored for profile '$profile'."
    return 0
  fi
  local found=0 f
  for f in "$src_dir"/*.pem; do
    [ -e "$f" ] || continue
    found=$((found + 1))
    local days
    days=$(cert_days_remaining "$f" 2>/dev/null || echo "?")
    printf '[%d] %s\n' "$found" "$(basename "$f")"
    printf '    Subject : %s\n' "$(cert_subject "$f")"
    printf '    Issuer  : %s\n' "$(cert_issuer "$f")"
    printf '    Expires : %s (%s days remaining)\n' "$(cert_enddate "$f")" "$days"
    printf '    SHA-256 : %s\n' "$(cert_sha256 "$f")"
  done
  [ "$found" -eq 0 ] && log_info "No certificates stored for profile '$profile'." || true
}

# ------------------------------------------------------------------------------
# OS Trust Store Install / Uninstall
# ------------------------------------------------------------------------------
install_os_certs_for_profile() {
  local profile="$1"
  local src_dir
  src_dir="$(cert_dir_for "$profile")/source"
  [ -d "$src_dir" ] || return 0

  local has_any=0 f
  for f in "$src_dir"/*.pem; do
    [ -e "$f" ] && { has_any=1; break; }
  done
  [ "$has_any" -eq 1 ] || return 0

  if [ "$OS_TYPE" = "darwin" ]; then
    local keychain="$HOME/Library/Keychains/login.keychain-db"
    local use_sudo=0
    if [ "$SYSTEM_WIDE" -eq 1 ] || [ "$(id -u)" -eq 0 ]; then
      keychain="/Library/Keychains/System.keychain"
      [ "$(id -u)" -ne 0 ] && use_sudo=1
    fi
    STATE_OS_CERT_KEYCHAIN="$keychain"
    local existing_shas
    existing_shas=$(security find-certificate -a -Z "$keychain" 2>/dev/null | awk '/SHA-256 hash:/{print $3}' || true)

    for f in "$src_dir"/*.pem; do
      [ -e "$f" ] || continue
      local sha_u
      sha_u=$(cert_sha256_upper "$f")
      if printf '%s\n' "$existing_shas" | grep -qx "$sha_u"; then
        log_debug "Certificate $sha_u already in $keychain"
      else
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would add certificate $sha_u to $keychain"
        else
          if [ "$use_sudo" -eq 1 ]; then
            sudo security add-trusted-cert -d -r trustRoot -k "$keychain" "$f" || die "Failed to trust cert in $keychain"
          else
            security add-trusted-cert -r trustRoot -k "$keychain" "$f" || die "Failed to trust cert in $keychain"
          fi
          log_ok "Trusted certificate in $keychain: $(cert_subject "$f")"
        fi
      fi
      case ",$STATE_OS_CERT_SHAS," in
        *",$sha_u,"*) ;;
        *) STATE_OS_CERT_SHAS="${STATE_OS_CERT_SHAS}${STATE_OS_CERT_SHAS:+,}${sha_u}" ;;
      esac
    done
  elif [ "$OS_TYPE" = "linux" ]; then
    local trust_dir="" update_cmd="" ext="crt"
    if [ -d /usr/local/share/ca-certificates ] && has_cmd update-ca-certificates; then
      trust_dir="/usr/local/share/ca-certificates"
      update_cmd="update-ca-certificates"
    elif [ -d /etc/pki/ca-trust/source/anchors ] && has_cmd update-ca-trust; then
      trust_dir="/etc/pki/ca-trust/source/anchors"
      update_cmd="update-ca-trust extract"
    elif [ -d /etc/ca-certificates/trust-source/anchors ] && has_cmd trust; then
      trust_dir="/etc/ca-certificates/trust-source/anchors"
      update_cmd="trust extract-compat"
    elif [ -d /etc/pki/trust/anchors ] && has_cmd update-ca-certificates; then
      trust_dir="/etc/pki/trust/anchors"
      update_cmd="update-ca-certificates"
    fi
    if [ -z "$trust_dir" ]; then
      log_warn "Unsupported Linux CA store layout; skipping OS cert install (tool env bundles still apply)."
      return 0
    fi
    local idx=0 changed=0
    local prefix=""
    [ "$(id -u)" -ne 0 ] && prefix="sudo"
    for f in "$src_dir"/*.pem; do
      [ -e "$f" ] || continue
      idx=$((idx + 1))
      local dest="$trust_dir/proxyset-${profile}-${idx}.${ext}"
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would install OS CA cert: $dest and run $update_cmd"
      else
        if ! $prefix cp "$f" "$dest" 2>/dev/null; then
          log_warn "Could not install OS cert to $dest (requires root/sudo); skipping OS cert store."
          return 0
        fi
        $prefix chmod 644 "$dest" 2>/dev/null || true
        changed=1
        case ",$STATE_OS_CERT_LINUX_FILES," in
          *",$dest,"*) ;;
          *) STATE_OS_CERT_LINUX_FILES="${STATE_OS_CERT_LINUX_FILES}${STATE_OS_CERT_LINUX_FILES:+,}${dest}" ;;
        esac
      fi
    done
    if [ "$changed" -eq 1 ]; then
      $prefix $update_cmd >/dev/null 2>&1 || log_warn "Command '$update_cmd' returned non-zero"
      log_ok "Updated Linux OS trust store ($update_cmd)"
    fi
  fi
}

uninstall_os_certs() {
  local target_profile="${1:-}"
  load_state
  if [ "$OS_TYPE" = "darwin" ]; then
    local keychain="${STATE_OS_CERT_KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}"
    [ "$SYSTEM_WIDE" -eq 1 ] && keychain="/Library/Keychains/System.keychain"
    local use_sudo=0
    [ "$keychain" = "/Library/Keychains/System.keychain" ] && [ "$(id -u)" -ne 0 ] && use_sudo=1

    local shas="$STATE_OS_CERT_SHAS"
    if [ -n "$target_profile" ] && [ -d "$(cert_dir_for "$target_profile")/source" ]; then
      shas=""
      local f
      for f in "$(cert_dir_for "$target_profile")/source"/*.pem; do
        [ -e "$f" ] || continue
        local s
        s=$(cert_sha256_upper "$f")
        shas="${shas}${shas:+,}${s}"
      done
    fi

    local old_ifs="$IFS"
    IFS=','
    for sha in $shas; do
      IFS="$old_ifs"
      [ -z "$sha" ] && continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would delete cert $sha from $keychain"
      else
        if [ "$use_sudo" -eq 1 ]; then
          sudo security delete-certificate -Z "$sha" "$keychain" >/dev/null 2>&1 || true
        else
          security delete-certificate -Z "$sha" "$keychain" >/dev/null 2>&1 || true
        fi
        log_ok "Removed certificate $sha from $keychain"
      fi
    done
    IFS="$old_ifs"
    if [ -z "$target_profile" ] && [ "$DRY_RUN" -eq 0 ]; then
      STATE_OS_CERT_SHAS=""
    fi
  elif [ "$OS_TYPE" = "linux" ]; then
    local prefix=""
    [ "$(id -u)" -ne 0 ] && prefix="sudo"
    local files="$STATE_OS_CERT_LINUX_FILES"
    if [ -n "$target_profile" ]; then
      local d
      for d in /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors /etc/ca-certificates/trust-source/anchors /etc/pki/trust/anchors; do
        [ -d "$d" ] || continue
        local match
        for match in "$d"/proxyset-"$target_profile"-*; do
          [ -e "$match" ] && files="${files}${files:+,}${match}"
        done
      done
    fi
    local removed=0 old_ifs="$IFS"
    IFS=','
    for f in $files; do
      IFS="$old_ifs"
      [ -z "$f" ] && continue
      if [ -e "$f" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would remove $f"
        else
          $prefix rm -f "$f" 2>/dev/null || log_warn "Could not remove $f"
          removed=1
        fi
      fi
    done
    IFS="$old_ifs"
    if [ "$removed" -eq 1 ]; then
      has_cmd update-ca-certificates && $prefix update-ca-certificates >/dev/null 2>&1 || true
      has_cmd update-ca-trust && $prefix update-ca-trust extract >/dev/null 2>&1 || true
      has_cmd trust && $prefix trust extract-compat >/dev/null 2>&1 || true
      log_ok "Removed proxyset certificates from Linux OS store"
    fi
    [ -z "$target_profile" ] && [ "$DRY_RUN" -eq 0 ] && STATE_OS_CERT_LINUX_FILES=""
  fi
}

# ------------------------------------------------------------------------------
# Backup & Restore Engine
# ------------------------------------------------------------------------------
ENV_VAR_LIST="HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT NODE_EXTRA_CA_CERTS AWS_CA_BUNDLE DENO_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO UV_NATIVE_TLS GOPROXY GOPRIVATE"

backup_dir_for() {
  printf '%s/backups/%s' "$PROXYSET_HOME" "$1"
}

save_kv_line() {
  local file="$1" key="$2" val="$3"
  printf '%s="%s"\n' "$key" "$(escape_conf_val "$val")" >> "$file"
}

backup_targets_to_dir() {
  local bdir="$1"
  local eff_targets="${2:-all}"
  [ "$DRY_RUN" -eq 1 ] && return 0
  mkdir -p "$bdir"

  # 1. Env snapshot
  local env_snap="$bdir/env.snapshot"
  : > "$env_snap"
  local v
  for v in $ENV_VAR_LIST; do
    if eval "[ -n \"\${${v}+x}\" ]"; then
      local cur
      eval "cur=\${${v}}"
      save_kv_line "$env_snap" "$v" "$cur"
    else
      save_kv_line "$env_snap" "$v" "__UNSET__"
    fi
  done

  # 2. Git snapshot
  if has_cmd git; then
    local git_snap="$bdir/git.snapshot"
    : > "$git_snap"
    local gk gv
    for gk in http.proxy https.proxy http.sslcainfo; do
      if gv=$(git config --global --get "$gk" 2>/dev/null); then
        save_kv_line "$git_snap" "$gk" "$gv"
      else
        save_kv_line "$git_snap" "$gk" "__UNSET__"
      fi
    done
  fi

  # 3. NPM snapshot
  if has_cmd npm; then
    local npm_snap="$bdir/npm.snapshot"
    : > "$npm_snap"
    local nk nv
    for nk in proxy https-proxy noproxy cafile; do
      nv=$(npm config get "$nk" 2>/dev/null || echo "null")
      if [ "$nv" = "null" ] || [ "$nv" = "undefined" ] || [ -z "$nv" ]; then
        save_kv_line "$npm_snap" "$nk" "__UNSET__"
      else
        save_kv_line "$npm_snap" "$nk" "$nv"
      fi
    done
  fi

  # 4. PIP snapshot
  local pip_bin=""
  has_cmd pip3 && pip_bin="pip3" || { has_cmd pip && pip_bin="pip"; }
  if [ -n "$pip_bin" ]; then
    local pip_snap="$bdir/pip.snapshot"
    : > "$pip_snap"
    local pk pv
    for pk in global.proxy global.cert; do
      if pv=$("$pip_bin" config get "$pk" 2>/dev/null); then
        save_kv_line "$pip_snap" "$pk" "$pv"
      else
        save_kv_line "$pip_snap" "$pk" "__UNSET__"
      fi
    done
  fi

  # 5. Curlrc
  local curl_meta="$bdir/curlrc.meta"
  if [ -f "$HOME/.curlrc" ]; then
    printf 'EXISTED="1"\n' > "$curl_meta"
    cp "$HOME/.curlrc" "$bdir/curlrc.bak"
  else
    printf 'EXISTED="0"\n' > "$curl_meta"
  fi

  # 6. Gradle properties
  local gradle_meta="$bdir/gradle.meta"
  if [ -f "$HOME/.gradle/gradle.properties" ]; then
    printf 'EXISTED="1"\n' > "$gradle_meta"
    cp "$HOME/.gradle/gradle.properties" "$bdir/gradle.properties.bak"
  else
    printf 'EXISTED="0"\n' > "$gradle_meta"
  fi

  # 7. Docker config.json
  local docker_meta="$bdir/docker.meta"
  if [ -f "$HOME/.docker/config.json" ]; then
    printf 'EXISTED="1"\n' > "$docker_meta"
    cp "$HOME/.docker/config.json" "$bdir/docker.config.json.bak"
  else
    printf 'EXISTED="0"\n' > "$docker_meta"
  fi

  # 8. Go env
  if has_cmd go; then
    local go_snap="$bdir/go.snapshot"
    : > "$go_snap"
    local gk gv
    for gk in GOPROXY GOPRIVATE; do
      gv=$(go env "$gk" 2>/dev/null || echo "")
      save_kv_line "$go_snap" "$gk" "$gv"
    done
  fi

  # 9. macOS OS proxy snapshot (only when os-proxy target is enabled)
  if [ "$OS_TYPE" = "darwin" ] && has_cmd networksetup && target_enabled "os-proxy" "$eff_targets"; then
    local mac_snap="$bdir/macos-proxy.snapshot"
    : > "$mac_snap"
    local svc
    svc=$(resolve_macos_service "${PROF_NETWORK_SERVICE:-auto}" 2>/dev/null || true)
    if [ -n "$svc" ]; then
      save_kv_line "$mac_snap" "SERVICE" "$svc"
      local wp swp bypass
      wp=$(networksetup -getwebproxy "$svc" 2>/dev/null | tr '\n' '|')
      swp=$(networksetup -getsecurewebproxy "$svc" 2>/dev/null | tr '\n' '|')
      bypass=$(networksetup -getproxybypassdomains "$svc" 2>/dev/null | tr '\n' ',')
      save_kv_line "$mac_snap" "WEBPROXY" "$wp"
      save_kv_line "$mac_snap" "SECUREWEBPROXY" "$swp"
      save_kv_line "$mac_snap" "BYPASS" "$bypass"
    fi
  fi
}

read_snapshot_value() {
  local file="$1" target_key="$2"
  [ -f "$file" ] || return 1
  local line key raw_val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      *=*)
        key="${line%%=*}"
        if [ "$key" = "$target_key" ]; then
          raw_val="${line#*=}"
          unescape_conf_val "$raw_val"
          return 0
        fi
        ;;
    esac
  done < "$file"
  return 1
}

# ------------------------------------------------------------------------------
# Target Normalization & Selection
# ------------------------------------------------------------------------------
target_enabled() {
  local want="$1"
  local targets_csv="${2:-all}"
  local norm
  norm=$(to_lower "$targets_csv")
  case ",$norm," in
    *",all,"*) return 0 ;;
    *",${want},"*) return 0 ;;
  esac
  return 1
}

# ------------------------------------------------------------------------------
# Target Handlers: ENV
# ------------------------------------------------------------------------------
apply_target_env() {
  local profile="$1"
  local cdir extra_pem bundle_pem env_sh
  cdir=$(cert_dir_for "$profile")
  extra_pem="$cdir/extra-ca.pem"
  bundle_pem="$cdir/ca-bundle.pem"
  env_sh="$PROXYSET_HOME/env.sh"

  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would generate $env_sh for profile '$profile'"
    return 0
  fi

  local tmp
  tmp=$(make_temp_file)
  cat > "$tmp" <<EOF
# Generated by proxyset (profile: $profile)
export PROXYSET_ACTIVE_PROFILE="$(escape_conf_val "$profile")"
EOF

  if [ -n "$PROF_HTTP_PROXY" ]; then
    cat >> "$tmp" <<EOF
export HTTP_PROXY="$(escape_conf_val "$PROF_HTTP_PROXY")"
export http_proxy="$(escape_conf_val "$PROF_HTTP_PROXY")"
EOF
  else
    printf 'unset HTTP_PROXY http_proxy\n' >> "$tmp"
  fi

  if [ -n "$PROF_HTTPS_PROXY" ]; then
    cat >> "$tmp" <<EOF
export HTTPS_PROXY="$(escape_conf_val "$PROF_HTTPS_PROXY")"
export https_proxy="$(escape_conf_val "$PROF_HTTPS_PROXY")"
EOF
  else
    printf 'unset HTTPS_PROXY https_proxy\n' >> "$tmp"
  fi

  if [ -n "$PROF_ALL_PROXY" ]; then
    cat >> "$tmp" <<EOF
export ALL_PROXY="$(escape_conf_val "$PROF_ALL_PROXY")"
export all_proxy="$(escape_conf_val "$PROF_ALL_PROXY")"
EOF
  else
    printf 'unset ALL_PROXY all_proxy\n' >> "$tmp"
  fi

  if [ -n "$PROF_NO_PROXY" ]; then
    cat >> "$tmp" <<EOF
export NO_PROXY="$(escape_conf_val "$PROF_NO_PROXY")"
export no_proxy="$(escape_conf_val "$PROF_NO_PROXY")"
EOF
  else
    printf 'unset NO_PROXY no_proxy\n' >> "$tmp"
  fi

  if [ -s "$extra_pem" ] && [ -s "$bundle_pem" ]; then
    cat >> "$tmp" <<EOF
export NODE_EXTRA_CA_CERTS="$(escape_conf_val "$extra_pem")"
export SSL_CERT_FILE="$(escape_conf_val "$bundle_pem")"
export REQUESTS_CA_BUNDLE="$(escape_conf_val "$bundle_pem")"
export CURL_CA_BUNDLE="$(escape_conf_val "$bundle_pem")"
export PIP_CERT="$(escape_conf_val "$bundle_pem")"
export AWS_CA_BUNDLE="$(escape_conf_val "$bundle_pem")"
export DENO_CERT="$(escape_conf_val "$bundle_pem")"
export CARGO_HTTP_CAINFO="$(escape_conf_val "$bundle_pem")"
export GIT_SSL_CAINFO="$(escape_conf_val "$bundle_pem")"
export UV_NATIVE_TLS="true"
EOF
  else
    printf 'unset NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT AWS_CA_BUNDLE DENO_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO UV_NATIVE_TLS\n' >> "$tmp"
  fi

  if [ -n "$PROF_GOPROXY" ]; then
    printf 'export GOPROXY="%s"\n' "$(escape_conf_val "$PROF_GOPROXY")" >> "$tmp"
  fi
  if [ -n "$PROF_GOPRIVATE" ]; then
    printf 'export GOPRIVATE="%s"\n' "$(escape_conf_val "$PROF_GOPRIVATE")" >> "$tmp"
  fi

  write_file_atomic "$env_sh" "$tmp" "644"
  log_ok "Updated env script: $env_sh"

  if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$OS_TYPE" = "linux" ] && [ "$(id -u)" -eq 0 ] && [ -f /etc/environment ]; then
    local block
    block=$(grep '^export ' "$env_sh" | sed 's/^export //' || true)
    update_managed_block "/etc/environment" "$block"
  fi
}

restore_target_env() {
  local bdir="$1"
  local env_sh="$PROXYSET_HOME/env.sh"
  local snap="$bdir/env.snapshot"

  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would reset $env_sh to baseline/unset"
    return 0
  fi

  local tmp
  tmp=$(make_temp_file)
  cat > "$tmp" <<'EOF'
# Generated by proxyset (inactive)
unset PROXYSET_ACTIVE_PROFILE
EOF

  local v val
  for v in $ENV_VAR_LIST; do
    val=$(read_snapshot_value "$snap" "$v" 2>/dev/null || echo "__UNSET__")
    if [ "$val" = "__UNSET__" ] || [ -z "$val" ]; then
      printf 'unset %s\n' "$v" >> "$tmp"
    else
      printf 'export %s="%s"\n' "$v" "$(escape_conf_val "$val")" >> "$tmp"
    fi
  done

  write_file_atomic "$env_sh" "$tmp" "644"
  log_ok "Reset env script: $env_sh"

  if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$OS_TYPE" = "linux" ] && [ "$(id -u)" -eq 0 ] && [ -f /etc/environment ]; then
    update_managed_block "/etc/environment" ""
  fi
}

cmd_env() {
  local shell_type=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --shell) shell_type="${2:-}"; shift 2 ;;
      *) die "Unknown option for env: $1" ;;
    esac
  done
  local env_sh="$PROXYSET_HOME/env.sh"
  if [ -z "$shell_type" ]; then
    case "${SHELL:-}" in
      *fish*) shell_type="fish" ;;
      *)      shell_type="sh" ;;
    esac
  fi
  if [ ! -f "$env_sh" ]; then
    if [ "$shell_type" = "fish" ]; then
      printf 'set -e PROXYSET_ACTIVE_PROFILE HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT NODE_EXTRA_CA_CERTS AWS_CA_BUNDLE DENO_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO UV_NATIVE_TLS\n'
    else
      printf 'unset PROXYSET_ACTIVE_PROFILE HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT NODE_EXTRA_CA_CERTS AWS_CA_BUNDLE DENO_CERT CARGO_HTTP_CAINFO GIT_SSL_CAINFO UV_NATIVE_TLS\n'
    fi
    return 0
  fi

  if [ "$shell_type" = "fish" ]; then
    local line
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in
        export\ *)
          local rest="${line#export }"
          local k="${rest%%=*}"
          local v="${rest#*=}"
          printf 'set -gx %s %s\n' "$k" "$v"
          ;;
        unset\ *)
          printf 'set -e %s\n' "${line#unset }"
          ;;
      esac
    done < "$env_sh"
  else
    cat "$env_sh"
  fi
}

# ------------------------------------------------------------------------------
# Target Handlers: OS Proxy (macOS networksetup / Linux GNOME gsettings + apt)
# ------------------------------------------------------------------------------
resolve_macos_service() {
  local requested="${1:-auto}"
  if [ "$requested" != "auto" ] && [ -n "$requested" ]; then
    printf '%s' "$requested"
    return 0
  fi

  local def_if=""
  def_if=$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}' || true)
  if [ -n "$def_if" ]; then
    local svc
    svc=$(networksetup -listnetworkserviceorder 2>/dev/null | awk -v dev="$def_if" '
      /^\([0-9]+\) / {
        name = $0
        sub(/^\([0-9]+\) /, "", name)
      }
      /^\(\*\) / { name = "" }
      index($0, "Device: " dev ")") > 0 && name != "" {
        print name
        exit
      }
    ')
    if [ -n "$svc" ]; then
      printf '%s' "$svc"
      return 0
    fi
  fi

  # Fallback: first enabled service from listallnetworkservices
  networksetup -listallnetworkservices 2>/dev/null | awk 'NR>1 && $0 !~ /^\*/ {print; exit}'
}

apply_target_os_proxy() {
  if [ "$OS_TYPE" = "darwin" ]; then
    has_cmd networksetup || { log_warn "networksetup not found; skipping os-proxy"; return 0; }
    local svc
    svc=$(resolve_macos_service "${PROF_NETWORK_SERVICE:-auto}" || true)
    if [ -z "$svc" ]; then
      log_warn "No active macOS network service detected; skipping os-proxy"
      return 0
    fi
    STATE_MACOS_SERVICES="$svc"

    if [ -n "$PROF_HTTP_PROXY" ]; then
      parse_proxy_url "$PROF_HTTP_PROXY"
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would run networksetup -setwebproxy '$svc' $PARSED_HOST $PARSED_PORT"
      else
        if [ -n "$PARSED_USER" ]; then
          networksetup -setwebproxy "$svc" "$PARSED_HOST" "$PARSED_PORT" on "$PARSED_USER" "$PARSED_PASS" >/dev/null 2>&1 || log_warn "networksetup -setwebproxy failed for $svc"
        else
          networksetup -setwebproxy "$svc" "$PARSED_HOST" "$PARSED_PORT" >/dev/null 2>&1 || log_warn "networksetup -setwebproxy failed for $svc"
        fi
        networksetup -setwebproxystate "$svc" on >/dev/null 2>&1 || true
      fi
    fi

    if [ -n "$PROF_HTTPS_PROXY" ]; then
      parse_proxy_url "$PROF_HTTPS_PROXY"
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would run networksetup -setsecurewebproxy '$svc' $PARSED_HOST $PARSED_PORT"
      else
        if [ -n "$PARSED_USER" ]; then
          networksetup -setsecurewebproxy "$svc" "$PARSED_HOST" "$PARSED_PORT" on "$PARSED_USER" "$PARSED_PASS" >/dev/null 2>&1 || log_warn "networksetup -setsecurewebproxy failed for $svc"
        else
          networksetup -setsecurewebproxy "$svc" "$PARSED_HOST" "$PARSED_PORT" >/dev/null 2>&1 || log_warn "networksetup -setsecurewebproxy failed for $svc"
        fi
        networksetup -setsecurewebproxystate "$svc" on >/dev/null 2>&1 || true
      fi
    fi

    if [ -n "$PROF_NO_PROXY" ]; then
      local domains=() old_ifs="$IFS" item
      IFS=','
      for item in $PROF_NO_PROXY; do
        IFS="$old_ifs"
        item=$(trim "$item")
        [ -z "$item" ] && continue
        case "$item" in
          .*) item="*${item}" ;;
        esac
        domains[${#domains[@]}]="$item"
      done
      IFS="$old_ifs"
      if [ "${#domains[@]}" -gt 0 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would run networksetup -setproxybypassdomains '$svc' ${domains[*]}"
        else
          networksetup -setproxybypassdomains "$svc" "${domains[@]}" >/dev/null 2>&1 || true
        fi
      fi
    fi
    [ "$DRY_RUN" -eq 0 ] && log_ok "Configured macOS system proxy on service '$svc'"
  elif [ "$OS_TYPE" = "linux" ]; then
    if has_cmd gsettings && gsettings list-schemas 2>/dev/null | grep -q 'org.gnome.system.proxy'; then
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would configure GNOME gsettings proxy"
      else
        gsettings set org.gnome.system.proxy mode 'manual' 2>/dev/null || true
        if [ -n "$PROF_HTTP_PROXY" ]; then
          parse_proxy_url "$PROF_HTTP_PROXY"
          gsettings set org.gnome.system.proxy.http host "$PARSED_HOST" 2>/dev/null || true
          gsettings set org.gnome.system.proxy.http port "$PARSED_PORT" 2>/dev/null || true
        fi
        if [ -n "$PROF_HTTPS_PROXY" ]; then
          parse_proxy_url "$PROF_HTTPS_PROXY"
          gsettings set org.gnome.system.proxy.https host "$PARSED_HOST" 2>/dev/null || true
          gsettings set org.gnome.system.proxy.https port "$PARSED_PORT" 2>/dev/null || true
        fi
        log_ok "Configured GNOME gsettings proxy"
      fi
    fi
    if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$(id -u)" -eq 0 ] && [ -d /etc/apt/apt.conf.d ]; then
      local apt_tmp
      apt_tmp=$(make_temp_file)
      : > "$apt_tmp"
      [ -n "$PROF_HTTP_PROXY" ] && printf 'Acquire::http::Proxy "%s";\n' "$PROF_HTTP_PROXY" >> "$apt_tmp"
      [ -n "$PROF_HTTPS_PROXY" ] && printf 'Acquire::https::Proxy "%s";\n' "$PROF_HTTPS_PROXY" >> "$apt_tmp"
      write_file_atomic "/etc/apt/apt.conf.d/95proxyset" "$apt_tmp" "644"
    fi
  fi
}

restore_target_os_proxy() {
  local bdir="$1"
  if [ "$OS_TYPE" = "darwin" ] && has_cmd networksetup; then
    local mac_snap="$bdir/macos-proxy.snapshot"
    local svc=""
    [ -f "$mac_snap" ] && svc=$(read_snapshot_value "$mac_snap" "SERVICE" 2>/dev/null || true)
    [ -z "$svc" ] && svc="${STATE_MACOS_SERVICES:-}"
    [ -z "$svc" ] && svc=$(resolve_macos_service "auto" 2>/dev/null || true)
    [ -z "$svc" ] && return 0

    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would disable/restore macOS system proxy on '$svc'"
      return 0
    fi

    local wp_raw="" swp_raw="" bypass_raw=""
    if [ -f "$mac_snap" ]; then
      wp_raw=$(read_snapshot_value "$mac_snap" "WEBPROXY" 2>/dev/null || true)
      swp_raw=$(read_snapshot_value "$mac_snap" "SECUREWEBPROXY" 2>/dev/null || true)
      bypass_raw=$(read_snapshot_value "$mac_snap" "BYPASS" 2>/dev/null || true)
    fi

    # Restore HTTP proxy
    if printf '%s' "$wp_raw" | grep -q 'Enabled: Yes'; then
      local srv port
      srv=$(printf '%s' "$wp_raw" | tr '|' '\n' | awk '/^Server:/{print $2}')
      port=$(printf '%s' "$wp_raw" | tr '|' '\n' | awk '/^Port:/{print $2}')
      [ -n "$srv" ] && [ -n "$port" ] && networksetup -setwebproxy "$svc" "$srv" "$port" >/dev/null 2>&1 || true
      networksetup -setwebproxystate "$svc" on >/dev/null 2>&1 || true
    else
      networksetup -setwebproxystate "$svc" off >/dev/null 2>&1 || true
    fi

    # Restore HTTPS proxy
    if printf '%s' "$swp_raw" | grep -q 'Enabled: Yes'; then
      local srv port
      srv=$(printf '%s' "$swp_raw" | tr '|' '\n' | awk '/^Server:/{print $2}')
      port=$(printf '%s' "$swp_raw" | tr '|' '\n' | awk '/^Port:/{print $2}')
      [ -n "$srv" ] && [ -n "$port" ] && networksetup -setsecurewebproxy "$svc" "$srv" "$port" >/dev/null 2>&1 || true
      networksetup -setsecurewebproxystate "$svc" on >/dev/null 2>&1 || true
    else
      networksetup -setsecurewebproxystate "$svc" off >/dev/null 2>&1 || true
    fi

    # Restore bypass domains
    if [ -n "$bypass_raw" ] && ! printf '%s' "$bypass_raw" | grep -q "There aren't any bypass domains"; then
      local domains=() old_ifs="$IFS" d
      IFS=','
      for d in $bypass_raw; do
        IFS="$old_ifs"
        d=$(trim "$d")
        [ -n "$d" ] && domains[${#domains[@]}]="$d"
      done
      IFS="$old_ifs"
      if [ "${#domains[@]}" -gt 0 ]; then
        networksetup -setproxybypassdomains "$svc" "${domains[@]}" >/dev/null 2>&1 || true
      fi
    else
      networksetup -setproxybypassdomains "$svc" "Empty" >/dev/null 2>&1 || true
    fi
    log_ok "Restored macOS system proxy on '$svc'"
  elif [ "$OS_TYPE" = "linux" ]; then
    if has_cmd gsettings && gsettings list-schemas 2>/dev/null | grep -q 'org.gnome.system.proxy'; then
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would reset GNOME gsettings proxy to none"
      else
        gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true
      fi
    fi
    if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$(id -u)" -eq 0 ] && [ -f /etc/apt/apt.conf.d/95proxyset ]; then
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would remove /etc/apt/apt.conf.d/95proxyset"
      else
        rm -f /etc/apt/apt.conf.d/95proxyset
      fi
    fi
  fi
}

# ------------------------------------------------------------------------------
# Target Handlers: Git, Node, Python, Curl, Java, Go, Docker
# ------------------------------------------------------------------------------
apply_target_git() {
  has_cmd git || return 0
  local profile="$1"
  local bundle_pem
  bundle_pem="$(cert_dir_for "$profile")/ca-bundle.pem"

  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would configure git global proxy and http.sslCAInfo"
    return 0
  fi

  if [ -n "$PROF_HTTP_PROXY" ]; then
    git config --global http.proxy "$PROF_HTTP_PROXY"
  else
    git config --global --unset-all http.proxy >/dev/null 2>&1 || true
  fi
  if [ -n "$PROF_HTTPS_PROXY" ]; then
    git config --global https.proxy "$PROF_HTTPS_PROXY"
  else
    git config --global --unset-all https.proxy >/dev/null 2>&1 || true
  fi
  if [ -s "$bundle_pem" ]; then
    git config --global http.sslCAInfo "$bundle_pem"
  else
    git config --global --unset-all http.sslCAInfo >/dev/null 2>&1 || true
  fi
  log_ok "Configured git global proxy/CA"
}

restore_target_git() {
  has_cmd git || return 0
  local bdir="$1"
  local snap="$bdir/git.snapshot"
  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would restore git global proxy and http.sslCAInfo"
    return 0
  fi
  local gk val
  for gk in http.proxy https.proxy http.sslcainfo; do
    val=$(read_snapshot_value "$snap" "$gk" 2>/dev/null || echo "__UNSET__")
    if [ "$val" = "__UNSET__" ] || [ -z "$val" ]; then
      git config --global --unset-all "$gk" >/dev/null 2>&1 || true
    else
      git config --global "$gk" "$val"
    fi
  done
  log_ok "Restored git global config"
}

apply_target_node() {
  local profile="$1"
  local bundle_pem
  bundle_pem="$(cert_dir_for "$profile")/ca-bundle.pem"

  if has_cmd npm; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would configure npm proxy/noproxy/cafile"
    else
      [ -n "$PROF_HTTP_PROXY" ] && npm config set proxy "$PROF_HTTP_PROXY" >/dev/null 2>&1 || npm config delete proxy >/dev/null 2>&1 || true
      [ -n "$PROF_HTTPS_PROXY" ] && npm config set https-proxy "$PROF_HTTPS_PROXY" >/dev/null 2>&1 || npm config delete https-proxy >/dev/null 2>&1 || true
      [ -n "$PROF_NO_PROXY" ] && npm config set noproxy "$PROF_NO_PROXY" >/dev/null 2>&1 || true
      if [ -s "$bundle_pem" ]; then
        npm config set cafile "$bundle_pem" >/dev/null 2>&1 || true
      else
        npm config delete cafile >/dev/null 2>&1 || true
      fi
      log_ok "Configured npm proxy/CA"
    fi
  fi

  if has_cmd pnpm; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would configure pnpm proxy/cafile"
    else
      [ -n "$PROF_HTTP_PROXY" ] && pnpm config set proxy "$PROF_HTTP_PROXY" >/dev/null 2>&1 || true
      [ -n "$PROF_HTTPS_PROXY" ] && pnpm config set https-proxy "$PROF_HTTPS_PROXY" >/dev/null 2>&1 || true
      [ -s "$bundle_pem" ] && pnpm config set cafile "$bundle_pem" >/dev/null 2>&1 || true
      log_ok "Configured pnpm proxy/CA"
    fi
  fi

  if has_cmd yarn; then
    local yver
    yver=$(yarn --version 2>/dev/null || echo "1")
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would configure yarn v$yver proxy"
    else
      case "$yver" in
        1.*)
          [ -n "$PROF_HTTP_PROXY" ] && yarn config set proxy "$PROF_HTTP_PROXY" >/dev/null 2>&1 || true
          [ -n "$PROF_HTTPS_PROXY" ] && yarn config set https-proxy "$PROF_HTTPS_PROXY" >/dev/null 2>&1 || true
          [ -s "$bundle_pem" ] && yarn config set cafile "$bundle_pem" >/dev/null 2>&1 || true
          ;;
        *)
          [ -n "$PROF_HTTP_PROXY" ] && yarn config set httpProxy "$PROF_HTTP_PROXY" >/dev/null 2>&1 || true
          [ -n "$PROF_HTTPS_PROXY" ] && yarn config set httpsProxy "$PROF_HTTPS_PROXY" >/dev/null 2>&1 || true
          ;;
      esac
      log_ok "Configured yarn proxy"
    fi
  fi
}

restore_target_node() {
  local bdir="$1"
  local snap="$bdir/npm.snapshot"
  if has_cmd npm; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would restore npm proxy/cafile"
    else
      local nk val
      for nk in proxy https-proxy noproxy cafile; do
        val=$(read_snapshot_value "$snap" "$nk" 2>/dev/null || echo "__UNSET__")
        if [ "$val" = "__UNSET__" ] || [ -z "$val" ]; then
          npm config delete "$nk" >/dev/null 2>&1 || true
        else
          npm config set "$nk" "$val" >/dev/null 2>&1 || true
        fi
      done
      log_ok "Restored npm config"
    fi
  fi
  if has_cmd pnpm && [ "$DRY_RUN" -eq 0 ]; then
    pnpm config delete proxy >/dev/null 2>&1 || true
    pnpm config delete https-proxy >/dev/null 2>&1 || true
    pnpm config delete cafile >/dev/null 2>&1 || true
  fi
  if has_cmd yarn && [ "$DRY_RUN" -eq 0 ]; then
    local yver
    yver=$(yarn --version 2>/dev/null || echo "1")
    case "$yver" in
      1.*)
        yarn config delete proxy >/dev/null 2>&1 || true
        yarn config delete https-proxy >/dev/null 2>&1 || true
        yarn config delete cafile >/dev/null 2>&1 || true
        ;;
      *)
        yarn config unset httpProxy >/dev/null 2>&1 || true
        yarn config unset httpsProxy >/dev/null 2>&1 || true
        ;;
    esac
  fi
}

apply_target_python() {
  local profile="$1"
  local pip_bin=""
  has_cmd pip3 && pip_bin="pip3" || { has_cmd pip && pip_bin="pip"; }
  [ -n "$pip_bin" ] || return 0

  local bundle_pem
  bundle_pem="$(cert_dir_for "$profile")/ca-bundle.pem"
  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would configure $pip_bin global.proxy and global.cert"
    return 0
  fi

  local pproxy="${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}"
  if [ -n "$pproxy" ]; then
    "$pip_bin" config set global.proxy "$pproxy" >/dev/null 2>&1 || true
  else
    "$pip_bin" config unset global.proxy >/dev/null 2>&1 || true
  fi
  if [ -s "$bundle_pem" ]; then
    "$pip_bin" config set global.cert "$bundle_pem" >/dev/null 2>&1 || true
  else
    "$pip_bin" config unset global.cert >/dev/null 2>&1 || true
  fi
  log_ok "Configured $pip_bin proxy/CA"
}

restore_target_python() {
  local bdir="$1"
  local pip_bin=""
  has_cmd pip3 && pip_bin="pip3" || { has_cmd pip && pip_bin="pip"; }
  [ -n "$pip_bin" ] || return 0
  local snap="$bdir/pip.snapshot"
  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would restore $pip_bin config"
    return 0
  fi
  local pk val
  for pk in global.proxy global.cert; do
    val=$(read_snapshot_value "$snap" "$pk" 2>/dev/null || echo "__UNSET__")
    if [ "$val" = "__UNSET__" ] || [ -z "$val" ]; then
      "$pip_bin" config unset "$pk" >/dev/null 2>&1 || true
    else
      "$pip_bin" config set "$pk" "$val" >/dev/null 2>&1 || true
    fi
  done
  log_ok "Restored $pip_bin config"
}

apply_target_curl() {
  local profile="$1"
  local bundle_pem
  bundle_pem="$(cert_dir_for "$profile")/ca-bundle.pem"
  local pproxy="${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}"

  local block=""
  if [ -n "$pproxy" ]; then
    block="proxy = \"${pproxy}\""
  fi
  if [ -n "$PROF_NO_PROXY" ]; then
    block="${block}${block:+$'\n'}noproxy = \"${PROF_NO_PROXY}\""
  fi
  if [ -s "$bundle_pem" ]; then
    block="${block}${block:+$'\n'}cacert = \"${bundle_pem}\""
  fi

  update_managed_block "$HOME/.curlrc" "$block"
  [ "$DRY_RUN" -eq 0 ] && log_ok "Configured $HOME/.curlrc"
}

restore_target_curl() {
  local bdir="$1"
  local meta="$bdir/curlrc.meta"
  local existed="1"
  [ -f "$meta" ] && existed=$(read_snapshot_value "$meta" "EXISTED" 2>/dev/null || echo "1")
  update_managed_block "$HOME/.curlrc" ""
  if [ "$DRY_RUN" -eq 0 ] && [ "$existed" = "0" ] && [ -f "$HOME/.curlrc" ] && [ ! -s "$HOME/.curlrc" ]; then
    rm -f "$HOME/.curlrc"
  fi
  [ "$DRY_RUN" -eq 0 ] && log_ok "Restored $HOME/.curlrc"
}

apply_target_java() {
  local profile="$1"
  local cdir src_dir jks_file
  cdir=$(cert_dir_for "$profile")
  src_dir="$cdir/source"
  jks_file="$cdir/cacerts.jks"

  # Import into system cacerts if writable or --java-system-cacerts and not --no-os-cert
  if has_cmd keytool && [ "$NO_OS_CERT" -eq 0 ] && [ -d "$src_dir" ]; then
    local sys_cacerts
    sys_cacerts=$(find_system_java_cacerts 2>/dev/null || true)
    if [ -n "$sys_cacerts" ]; then
      if [ -w "$sys_cacerts" ] || [ "$JAVA_SYSTEM_CACERTS" -eq 1 ]; then
        local f idx=0 prefix=""
        [ ! -w "$sys_cacerts" ] && [ "$(id -u)" -ne 0 ] && prefix="sudo"
        for f in "$src_dir"/*.pem; do
          [ -e "$f" ] || continue
          idx=$((idx + 1))
          local alias_name="proxyset-${profile}-${idx}"
          if [ "$DRY_RUN" -eq 1 ]; then
            log_dry "Would import $alias_name into Java cacerts ($sys_cacerts)"
          else
            $prefix keytool -delete -alias "$alias_name" -keystore "$sys_cacerts" -storepass changeit >/dev/null 2>&1 || true
            $prefix keytool -importcert -noprompt -trustcacerts -alias "$alias_name" -file "$f" -keystore "$sys_cacerts" -storepass changeit >/dev/null 2>&1 || log_warn "Could not import $alias_name into $sys_cacerts"
          fi
        done
      else
        log_debug "System Java cacerts not writable ($sys_cacerts); using $jks_file (pass --java-system-cacerts to update system cacerts)"
      fi
    fi
  fi

  # Gradle properties (only if ~/.gradle exists or gradle is installed)
  if [ -d "$HOME/.gradle" ] || has_cmd gradle; then
    local gblock=""
    if [ -n "$PROF_HTTP_PROXY" ]; then
      parse_proxy_url "$PROF_HTTP_PROXY"
      gblock="systemProp.http.proxyHost=${PARSED_HOST}"$'\n'"systemProp.http.proxyPort=${PARSED_PORT}"
      if [ -n "$PARSED_USER" ]; then
        gblock="${gblock}"$'\n'"systemProp.http.proxyUser=${PARSED_USER}"$'\n'"systemProp.http.proxyPassword=${PARSED_PASS}"
      fi
    fi
    if [ -n "$PROF_HTTPS_PROXY" ]; then
      parse_proxy_url "$PROF_HTTPS_PROXY"
      gblock="${gblock}${gblock:+$'\n'}systemProp.https.proxyHost=${PARSED_HOST}"$'\n'"systemProp.https.proxyPort=${PARSED_PORT}"
      if [ -n "$PARSED_USER" ]; then
        gblock="${gblock}"$'\n'"systemProp.https.proxyUser=${PARSED_USER}"$'\n'"systemProp.https.proxyPassword=${PARSED_PASS}"
      fi
    fi
    if [ -n "$PROF_NO_PROXY" ]; then
      local non_proxy="" old_ifs="$IFS" item
      IFS=','
      for item in $PROF_NO_PROXY; do
        IFS="$old_ifs"
        item=$(trim "$item")
        [ -z "$item" ] && continue
        case "$item" in
          .*) item="*${item}" ;;
        esac
        non_proxy="${non_proxy}${non_proxy:+|}${item}"
      done
      IFS="$old_ifs"
      if [ -n "$non_proxy" ]; then
        gblock="${gblock}${gblock:+$'\n'}systemProp.http.nonProxyHosts=${non_proxy}"$'\n'"systemProp.https.nonProxyHosts=${non_proxy}"
      fi
    fi
    if [ -s "$jks_file" ]; then
      gblock="${gblock}${gblock:+$'\n'}systemProp.javax.net.ssl.trustStore=${jks_file}"$'\n'"systemProp.javax.net.ssl.trustStorePassword=changeit"
    fi
    update_managed_block "$HOME/.gradle/gradle.properties" "$gblock"
    [ "$DRY_RUN" -eq 0 ] && log_ok "Configured Gradle proxy/trustStore in $HOME/.gradle/gradle.properties"
  fi
}

restore_target_java() {
  local bdir="$1"
  local meta="$bdir/gradle.meta"
  local existed="1"
  [ -f "$meta" ] && existed=$(read_snapshot_value "$meta" "EXISTED" 2>/dev/null || echo "1")

  if [ -f "$HOME/.gradle/gradle.properties" ]; then
    update_managed_block "$HOME/.gradle/gradle.properties" ""
    if [ "$DRY_RUN" -eq 0 ] && [ "$existed" = "0" ] && [ -f "$HOME/.gradle/gradle.properties" ] && [ ! -s "$HOME/.gradle/gradle.properties" ]; then
      rm -f "$HOME/.gradle/gradle.properties"
    fi
  fi

  if [ "$PURGE_CERTS" -eq 1 ] && has_cmd keytool; then
    local sys_cacerts
    sys_cacerts=$(find_system_java_cacerts 2>/dev/null || true)
    if [ -n "$sys_cacerts" ] && { [ -w "$sys_cacerts" ] || [ "$JAVA_SYSTEM_CACERTS" -eq 1 ]; }; then
      local prefix=""
      [ ! -w "$sys_cacerts" ] && [ "$(id -u)" -ne 0 ] && prefix="sudo"
      local aliases
      aliases=$(keytool -list -keystore "$sys_cacerts" -storepass changeit 2>/dev/null | awk -F',' '/^proxyset-/{print $1}' || true)
      local al
      while IFS= read -r al; do
        [ -z "$al" ] && continue
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would delete Java alias $al from $sys_cacerts"
        else
          $prefix keytool -delete -alias "$al" -keystore "$sys_cacerts" -storepass changeit >/dev/null 2>&1 || true
        fi
      done <<EOF
$aliases
EOF
    fi
  fi
}

apply_target_go() {
  has_cmd go || return 0
  if [ -n "$PROF_GOPROXY" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would set go env -w GOPROXY=$PROF_GOPROXY"
    else
      go env -w "GOPROXY=$PROF_GOPROXY" >/dev/null 2>&1 || true
    fi
  fi
  if [ -n "$PROF_GOPRIVATE" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would set go env -w GOPRIVATE=$PROF_GOPRIVATE"
    else
      go env -w "GOPRIVATE=$PROF_GOPRIVATE" >/dev/null 2>&1 || true
    fi
  fi
  [ "$DRY_RUN" -eq 0 ] && log_ok "Verified Go proxy environment"
}

restore_target_go() {
  has_cmd go || return 0
  local bdir="$1"
  local snap="$bdir/go.snapshot"
  [ -f "$snap" ] || return 0
  if [ "$DRY_RUN" -eq 1 ]; then
    log_dry "Would restore Go env GOPROXY/GOPRIVATE"
    return 0
  fi
  local gk val
  for gk in GOPROXY GOPRIVATE; do
    val=$(read_snapshot_value "$snap" "$gk" 2>/dev/null || echo "")
    if [ -z "$val" ]; then
      go env -u "$gk" >/dev/null 2>&1 || true
    else
      go env -w "${gk}=${val}" >/dev/null 2>&1 || true
    fi
  done
}

apply_target_docker() {
  local dcfg="$HOME/.docker/config.json"
  if [ -d "$HOME/.docker" ] || has_cmd docker || [ -f "$dcfg" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would update $dcfg proxies.default"
    elif has_cmd python3; then
      mkdir -p "$HOME/.docker"
      python3 - "$dcfg" "$PROF_HTTP_PROXY" "$PROF_HTTPS_PROXY" "$PROF_NO_PROXY" <<'PYEOF'
import json, os, sys
path, hp, hsp, np = sys.argv[1:]
data = {}
if os.path.exists(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read().strip()
            if content:
                data = json.loads(content)
    except Exception:
        pass
if not isinstance(data, dict):
    data = {}
proxies = data.setdefault("proxies", {})
default = proxies.setdefault("default", {})
if hp:
    default["httpProxy"] = hp
else:
    default.pop("httpProxy", None)
if hsp:
    default["httpsProxy"] = hsp
else:
    default.pop("httpsProxy", None)
if np:
    default["noProxy"] = np
else:
    default.pop("noProxy", None)
tmp = path + ".proxyset.tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
os.replace(tmp, path)
PYEOF
      log_ok "Configured Docker client proxy in $dcfg"
    else
      log_warn "python3 not available to safely edit $dcfg; skipping Docker JSON update"
    fi
  fi

  if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$OS_TYPE" = "linux" ] && [ "$(id -u)" -eq 0 ] && has_cmd systemctl; then
    local dropin="/etc/systemd/system/docker.service.d/proxyset.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would write Docker systemd drop-in $dropin"
    else
      local tmp
      tmp=$(make_temp_file)
      printf '[Service]\n' > "$tmp"
      [ -n "$PROF_HTTP_PROXY" ] && printf 'Environment="HTTP_PROXY=%s"\n' "$PROF_HTTP_PROXY" >> "$tmp"
      [ -n "$PROF_HTTPS_PROXY" ] && printf 'Environment="HTTPS_PROXY=%s"\n' "$PROF_HTTPS_PROXY" >> "$tmp"
      [ -n "$PROF_NO_PROXY" ] && printf 'Environment="NO_PROXY=%s"\n' "$PROF_NO_PROXY" >> "$tmp"
      write_file_atomic "$dropin" "$tmp" "644"
      systemctl daemon-reload >/dev/null 2>&1 || true
      if [ "$RESTART_DOCKER" -eq 1 ]; then
        systemctl restart docker >/dev/null 2>&1 || log_warn "Failed to restart docker service"
      fi
    fi
  fi
}

restore_target_docker() {
  local bdir="$1"
  local dcfg="$HOME/.docker/config.json"
  local meta="$bdir/docker.meta"
  local existed="1"
  [ -f "$meta" ] && existed=$(read_snapshot_value "$meta" "EXISTED" 2>/dev/null || echo "1")

  if [ -f "$dcfg" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would remove proxies.default from $dcfg"
    elif [ "$existed" = "0" ]; then
      rm -f "$dcfg"
      log_ok "Removed $dcfg (did not exist before proxyset)"
    elif has_cmd python3; then
      python3 - "$dcfg" <<'PYEOF'
import json, os, sys
path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    sys.exit(0)
if isinstance(data, dict) and isinstance(data.get("proxies"), dict):
    data["proxies"].pop("default", None)
    if not data["proxies"]:
        data.pop("proxies", None)
    tmp = path + ".proxyset.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
PYEOF
      log_ok "Restored Docker client config $dcfg"
    fi
  fi

  if [ "$SYSTEM_WIDE" -eq 1 ] && [ "$OS_TYPE" = "linux" ] && [ "$(id -u)" -eq 0 ] && [ -f /etc/systemd/system/docker.service.d/proxyset.conf ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_dry "Would remove /etc/systemd/system/docker.service.d/proxyset.conf"
    else
      rm -f /etc/systemd/system/docker.service.d/proxyset.conf
      has_cmd systemctl && systemctl daemon-reload >/dev/null 2>&1 || true
      [ "$RESTART_DOCKER" -eq 1 ] && has_cmd systemctl && systemctl restart docker >/dev/null 2>&1 || true
    fi
  fi
}

# ------------------------------------------------------------------------------
# Core Lifecycle Commands: on, off, restore, backups
# ------------------------------------------------------------------------------
cmd_on() {
  local profile=""
  local cli_http="" cli_https="" cli_all="" cli_no="" cli_targets="" cli_extract="" cli_netsvc=""
  local cli_certs=()
  local has_inline=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --http-proxy)       cli_http=$(normalize_proxy_url "${2:-}"); has_inline=1; shift 2 ;;
      --https-proxy)      cli_https=$(normalize_proxy_url "${2:-}"); has_inline=1; shift 2 ;;
      --all-proxy)        cli_all=$(normalize_proxy_url "${2:-}"); has_inline=1; shift 2 ;;
      --no-proxy)         cli_no="${2:-}"; has_inline=1; shift 2 ;;
      --cert)             cli_certs[${#cli_certs[@]}]="${2:-}"; has_inline=1; shift 2 ;;
      --extract-from)     cli_extract="${2:-}"; has_inline=1; shift 2 ;;
      --targets)          cli_targets="${2:-}"; shift 2 ;;
      --network-service)  cli_netsvc="${2:-}"; shift 2 ;;
      --no-os-cert)       NO_OS_CERT=1; shift ;;
      --system)           SYSTEM_WIDE=1; shift ;;
      --java-system-cacerts) JAVA_SYSTEM_CACERTS=1; shift ;;
      --restart-docker)   RESTART_DOCKER=1; shift ;;
      --yes|-y)           ASSUME_YES=1; shift ;;
      --dry-run)          DRY_RUN=1; shift ;;
      -*)                 die "Unknown option for on: $1" ;;
      *)
        if [ -z "$profile" ]; then
          profile="$1"
        else
          die "Unexpected positional argument: $1"
        fi
        shift
        ;;
    esac
  done

  if [ -z "$profile" ]; then
    if [ "$has_inline" -eq 1 ]; then
      profile="default"
    else
      profile=$(resolve_default_profile_name 2>/dev/null || true)
      [ -n "$profile" ] || die "Specify a profile name (or run 'proxyset init' to create one)"
    fi
  fi
  validate_profile_name "$profile"

  if [ -f "$(profile_path "$profile")" ]; then
    load_profile "$profile"
  else
    [ "$has_inline" -eq 1 ] || die "Profile '$profile' does not exist"
    reset_profile_vars
    PROF_NAME="$profile"
  fi

  # Apply inline overrides
  [ -n "$cli_http" ] && PROF_HTTP_PROXY="$cli_http"
  [ -n "$cli_https" ] && PROF_HTTPS_PROXY="$cli_https"
  if [ -n "$cli_http" ] && [ -z "$cli_https" ] && [ -z "$PROF_HTTPS_PROXY" ]; then
    PROF_HTTPS_PROXY="$cli_http"
  fi
  [ -n "$cli_all" ] && PROF_ALL_PROXY="$cli_all"
  [ -n "$cli_no" ] && PROF_NO_PROXY="$cli_no"
  [ -n "$cli_targets" ] && PROF_TARGETS="$cli_targets"
  [ -n "$cli_extract" ] && PROF_CERT_EXTRACT_URL="$cli_extract"
  [ -n "$cli_netsvc" ] && PROF_NETWORK_SERVICE="$cli_netsvc"

  if [ "${#cli_certs[@]}" -gt 0 ]; then
    local joined="" cp
    for cp in "${cli_certs[@]}"; do
      joined="${joined}${joined:+,}${cp}"
    done
    PROF_CERT_FILES="$joined"
  fi

  if [ "$has_inline" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
    save_profile_vars "$profile"
  fi

  # Import configured local certs if any
  if [ -n "$PROF_CERT_FILES" ]; then
    local old_ifs="$IFS" cp
    IFS=','
    for cp in $PROF_CERT_FILES; do
      IFS="$old_ifs"
      cp=$(trim "$cp")
      [ -n "$cp" ] && import_cert_path_to_profile "$profile" "$cp"
    done
    IFS="$old_ifs"
  fi

  # Auto-extract from CERT_EXTRACT_URL if no certs imported yet
  local src_dir
  src_dir="$(cert_dir_for "$profile")/source"
  local has_src=0
  if [ -d "$src_dir" ]; then
    local f
    for f in "$src_dir"/*.pem; do
      [ -e "$f" ] && { has_src=1; break; }
    done
  fi
  if [ "$has_src" -eq 0 ] && [ -n "$PROF_CERT_EXTRACT_URL" ]; then
    local ext_proxy="${PROF_CERT_EXTRACT_PROXY:-${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}}"
    local ext_args=(--url "$PROF_CERT_EXTRACT_URL" --profile "$profile")
    [ -n "$ext_proxy" ] && ext_args+=(--proxy "$ext_proxy")
    [ "$ASSUME_YES" -eq 1 ] && ext_args+=(--yes)
    cmd_cert_extract "${ext_args[@]}" || log_warn "Auto certificate extraction skipped/cancelled; continuing without extracted cert"
  fi

  rebuild_profile_certs "$profile"

  local eff_targets="${cli_targets:-$PROF_TARGETS}"
  log_info "Applying profile '$profile' (targets: $eff_targets)..."

  # Baseline snapshot ONLY when transitioning OFF -> ON
  load_state
  local base_dir ts_id ts_dir
  base_dir=$(backup_dir_for "baseline")
  if [ -z "$STATE_ACTIVE_PROFILE" ] && [ ! -f "$base_dir/env.snapshot" ]; then
    log_info "Taking baseline backup before applying proxy settings..."
    backup_targets_to_dir "$base_dir" "$eff_targets"
  fi
  ts_id="$(date +"%Y%m%d-%H%M%S")-${profile}"
  ts_dir=$(backup_dir_for "$ts_id")
  backup_targets_to_dir "$ts_dir" "$eff_targets"

  target_enabled "env" "$eff_targets"      && apply_target_env "$profile"
  target_enabled "os-proxy" "$eff_targets" && apply_target_os_proxy
  if [ "$NO_OS_CERT" -eq 0 ] && target_enabled "os-cert" "$eff_targets"; then
    install_os_certs_for_profile "$profile"
  fi
  target_enabled "git" "$eff_targets"      && apply_target_git "$profile"
  target_enabled "node" "$eff_targets"     && apply_target_node "$profile"
  target_enabled "python" "$eff_targets"   && apply_target_python "$profile"
  target_enabled "curl" "$eff_targets"     && apply_target_curl "$profile"
  target_enabled "java" "$eff_targets"     && apply_target_java "$profile"
  target_enabled "go" "$eff_targets"       && apply_target_go
  target_enabled "docker" "$eff_targets"   && apply_target_docker

  if [ "$DRY_RUN" -eq 0 ]; then
    STATE_ACTIVE_PROFILE="$profile"
    STATE_APPLIED_AT="$(date +"%Y-%m-%dT%H:%M:%S%z")"
    STATE_APPLIED_TARGETS="$eff_targets"
    save_state
    log_ok "Profile '$profile' is now ACTIVE."
    if [ -z "${PROXYSET_SHELL_WRAPPED:-}" ]; then
      log_info "To apply env vars to this terminal now, run: eval \"\$(proxyset env)\""
    fi
  fi
}

cmd_off() {
  local cli_targets=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --targets)     cli_targets="${2:-}"; shift 2 ;;
      --purge-certs) PURGE_CERTS=1; shift ;;
      --system)      SYSTEM_WIDE=1; shift ;;
      --dry-run)     DRY_RUN=1; shift ;;
      *)             die "Unknown option for off: $1" ;;
    esac
  done

  load_state
  local base_dir
  base_dir=$(backup_dir_for "baseline")
  local eff_targets="${cli_targets:-${STATE_APPLIED_TARGETS:-all}}"

  log_info "Turning OFF proxyset (targets: $eff_targets)..."
  target_enabled "env" "$eff_targets"      && restore_target_env "$base_dir"
  target_enabled "os-proxy" "$eff_targets" && restore_target_os_proxy "$base_dir"
  target_enabled "git" "$eff_targets"      && restore_target_git "$base_dir"
  target_enabled "node" "$eff_targets"     && restore_target_node "$base_dir"
  target_enabled "python" "$eff_targets"   && restore_target_python "$base_dir"
  target_enabled "curl" "$eff_targets"     && restore_target_curl "$base_dir"
  target_enabled "java" "$eff_targets"     && restore_target_java "$base_dir"
  target_enabled "go" "$eff_targets"       && restore_target_go "$base_dir"
  target_enabled "docker" "$eff_targets"   && restore_target_docker "$base_dir"

  if [ "$PURGE_CERTS" -eq 1 ]; then
    uninstall_os_certs ""
  fi

  if [ "$DRY_RUN" -eq 0 ]; then
    STATE_ACTIVE_PROFILE=""
    STATE_APPLIED_AT=""
    STATE_APPLIED_TARGETS=""
    STATE_MACOS_SERVICES=""
    save_state
    log_ok "proxyset is now OFF."
  fi
}

cmd_restore() {
  local id="${1:-baseline}"
  local bdir
  bdir=$(backup_dir_for "$id")
  [ -d "$bdir" ] || die "Backup '$id' not found at $bdir"

  log_info "Restoring configuration from backup '$id'..."
  restore_target_env "$bdir"
  if [ -f "$bdir/macos-proxy.snapshot" ]; then
    restore_target_os_proxy "$bdir"
  fi
  restore_target_git "$bdir"
  restore_target_node "$bdir"
  restore_target_python "$bdir"

  if [ -f "$bdir/curlrc.meta" ]; then
    local ex
    ex=$(read_snapshot_value "$bdir/curlrc.meta" "EXISTED" 2>/dev/null || echo "0")
    if [ "$DRY_RUN" -eq 0 ]; then
      if [ "$ex" = "1" ] && [ -f "$bdir/curlrc.bak" ]; then
        cp "$bdir/curlrc.bak" "$HOME/.curlrc"
      elif [ "$ex" = "0" ]; then
        rm -f "$HOME/.curlrc"
      fi
    fi
  fi

  if [ -f "$bdir/gradle.meta" ]; then
    local ex
    ex=$(read_snapshot_value "$bdir/gradle.meta" "EXISTED" 2>/dev/null || echo "0")
    if [ "$DRY_RUN" -eq 0 ]; then
      if [ "$ex" = "1" ] && [ -f "$bdir/gradle.properties.bak" ]; then
        mkdir -p "$HOME/.gradle"
        cp "$bdir/gradle.properties.bak" "$HOME/.gradle/gradle.properties"
      elif [ "$ex" = "0" ]; then
        rm -f "$HOME/.gradle/gradle.properties"
      fi
    fi
  fi

  if [ -f "$bdir/docker.meta" ]; then
    local ex
    ex=$(read_snapshot_value "$bdir/docker.meta" "EXISTED" 2>/dev/null || echo "0")
    if [ "$DRY_RUN" -eq 0 ]; then
      if [ "$ex" = "1" ] && [ -f "$bdir/docker.config.json.bak" ]; then
        mkdir -p "$HOME/.docker"
        cp "$bdir/docker.config.json.bak" "$HOME/.docker/config.json"
      elif [ "$ex" = "0" ]; then
        rm -f "$HOME/.docker/config.json"
      fi
    fi
  fi

  restore_target_go "$bdir"

  if [ "$id" = "baseline" ] && [ "$DRY_RUN" -eq 0 ]; then
    load_state
    STATE_ACTIVE_PROFILE=""
    STATE_APPLIED_AT=""
    STATE_APPLIED_TARGETS=""
    save_state
  fi
  log_ok "Restored backup '$id'."
}

cmd_backups() {
  local dir="$PROXYSET_HOME/backups"
  if [ ! -d "$dir" ]; then
    log_info "No backups found."
    return 0
  fi
  local d
  for d in "$dir"/*; do
    [ -d "$d" ] || continue
    printf '  - %s\n' "$(basename "$d")"
  done
}

# ------------------------------------------------------------------------------
# Profile & Init CLI Subcommands
# ------------------------------------------------------------------------------
cmd_profile() {
  local sub="${1:-list}"
  shift || true
  case "$sub" in
    save)
      local name="${1:-}"
      [ -n "$name" ] || die "Usage: proxyset profile save <name> [options]"
      shift
      validate_profile_name "$name"
      if [ -f "$(profile_path "$name")" ]; then
        load_profile "$name"
      else
        reset_profile_vars
        PROF_NAME="$name"
      fi

      local certs=() ssids=() gws=() dnss=()
      local has_cert=0 has_ssid=0 has_gw=0 has_dns=0
      while [ $# -gt 0 ]; do
        case "$1" in
          --http-proxy)       PROF_HTTP_PROXY=$(normalize_proxy_url "${2:-}"); shift 2 ;;
          --https-proxy)      PROF_HTTPS_PROXY=$(normalize_proxy_url "${2:-}"); shift 2 ;;
          --all-proxy)        PROF_ALL_PROXY=$(normalize_proxy_url "${2:-}"); shift 2 ;;
          --no-proxy)         PROF_NO_PROXY="${2:-}"; shift 2 ;;
          --cert)             certs[${#certs[@]}]="${2:-}"; has_cert=1; shift 2 ;;
          --extract-from)     PROF_CERT_EXTRACT_URL="${2:-}"; shift 2 ;;
          --extract-proxy)    PROF_CERT_EXTRACT_PROXY=$(normalize_proxy_url "${2:-}"); shift 2 ;;
          --targets)          PROF_TARGETS="${2:-all}"; shift 2 ;;
          --network-service)  PROF_NETWORK_SERVICE="${2:-auto}"; shift 2 ;;
          --detect-ssid)      ssids[${#ssids[@]}]="${2:-}"; has_ssid=1; shift 2 ;;
          --detect-gateway)   gws[${#gws[@]}]="${2:-}"; has_gw=1; shift 2 ;;
          --detect-dns)       dnss[${#dnss[@]}]="${2:-}"; has_dns=1; shift 2 ;;
          --detect-reachable) PROF_DETECT_PROXY_REACHABLE="true"; shift ;;
          --no-detect-reachable) PROF_DETECT_PROXY_REACHABLE="false"; shift ;;
          --priority)         PROF_DETECT_PRIORITY="${2:-50}"; shift 2 ;;
          --goproxy)          PROF_GOPROXY="${2:-}"; shift 2 ;;
          --goprivate)        PROF_GOPRIVATE="${2:-}"; shift 2 ;;
          *) die "Unknown option for profile save: $1" ;;
        esac
      done

      if [ -n "$PROF_HTTP_PROXY" ] && [ -z "$PROF_HTTPS_PROXY" ]; then
        PROF_HTTPS_PROXY="$PROF_HTTP_PROXY"
      fi

      if [ "$has_cert" -eq 1 ]; then
        local joined="" x
        for x in "${certs[@]}"; do joined="${joined}${joined:+,}${x}"; done
        PROF_CERT_FILES="$joined"
      fi
      if [ "$has_ssid" -eq 1 ]; then
        local joined="" x
        for x in "${ssids[@]}"; do joined="${joined}${joined:+,}${x}"; done
        PROF_DETECT_SSIDS="$joined"
      fi
      if [ "$has_gw" -eq 1 ]; then
        local joined="" x
        for x in "${gws[@]}"; do joined="${joined}${joined:+,}${x}"; done
        PROF_DETECT_GATEWAYS="$joined"
      fi
      if [ "$has_dns" -eq 1 ]; then
        local joined="" x
        for x in "${dnss[@]}"; do joined="${joined}${joined:+,}${x}"; done
        PROF_DETECT_DNS_SUFFIXES="$joined"
      fi

      save_profile_vars "$name"
      if [ -n "$PROF_CERT_FILES" ]; then
        local old_ifs="$IFS" cp
        IFS=','
        for cp in $PROF_CERT_FILES; do
          IFS="$old_ifs"
          cp=$(trim "$cp")
          [ -n "$cp" ] && import_cert_path_to_profile "$name" "$cp"
        done
        IFS="$old_ifs"
        rebuild_profile_certs "$name"
      fi
      log_ok "Saved profile '$name' -> $(profile_path "$name")"
      ;;
    list)
      load_state
      local found=0 p
      while IFS= read -r p; do
        [ -z "$p" ] && continue
        found=1
        load_profile "$p"
        local mark=" "
        [ "$STATE_ACTIVE_PROFILE" = "$p" ] && mark="*"
        printf ' %s %-16s proxy=%s\n' "$mark" "$p" "$(mask_proxy_url "${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}")"
      done <<EOF
$(list_profile_names)
EOF
      [ "$found" -eq 0 ] && log_info "No profiles found. Run 'proxyset init' or 'proxyset profile save <name> ...'" || true
      ;;
    show)
      local name="${1:-}"
      [ -n "$name" ] || die "Usage: proxyset profile show <name>"
      load_profile "$name"
      printf 'Profile        : %s\n' "$PROF_NAME"
      printf 'HTTP_PROXY     : %s\n' "$(mask_proxy_url "$PROF_HTTP_PROXY")"
      printf 'HTTPS_PROXY    : %s\n' "$(mask_proxy_url "$PROF_HTTPS_PROXY")"
      printf 'ALL_PROXY      : %s\n' "$(mask_proxy_url "$PROF_ALL_PROXY")"
      printf 'NO_PROXY       : %s\n' "$PROF_NO_PROXY"
      printf 'CERT_FILES     : %s\n' "$PROF_CERT_FILES"
      printf 'EXTRACT_URL    : %s\n' "$PROF_CERT_EXTRACT_URL"
      printf 'TARGETS        : %s\n' "$PROF_TARGETS"
      printf 'NETWORK_SERVICE: %s\n' "$PROF_NETWORK_SERVICE"
      printf 'DETECT_SSIDS   : %s\n' "$PROF_DETECT_SSIDS"
      printf 'DETECT_GATEWAYS: %s\n' "$PROF_DETECT_GATEWAYS"
      printf 'DETECT_DNS     : %s\n' "$PROF_DETECT_DNS_SUFFIXES"
      printf 'DETECT_REACH   : %s\n' "$PROF_DETECT_PROXY_REACHABLE"
      printf 'PRIORITY       : %s\n' "$PROF_DETECT_PRIORITY"
      ;;
    delete)
      local name="${1:-}"
      [ -n "$name" ] || die "Usage: proxyset profile delete <name>"
      validate_profile_name "$name"
      local pfile
      pfile=$(profile_path "$name")
      [ -f "$pfile" ] || die "Profile '$name' not found"
      if [ "$DRY_RUN" -eq 1 ]; then
        log_dry "Would delete profile $pfile"
      else
        rm -f "$pfile"
        rm -rf "$(cert_dir_for "$name")"
        log_ok "Deleted profile '$name'"
      fi
      ;;
    *)
      die "Unknown profile subcommand: $sub"
      ;;
  esac
}

cmd_cert() {
  local sub="${1:-list}"
  shift || true
  case "$sub" in
    extract)   cmd_cert_extract "$@" ;;
    import)
      local profile="${1:-}"
      [ -n "$profile" ] || die "Usage: proxyset cert import <profile> <file-or-dir>..."
      shift
      [ $# -gt 0 ] || die "Specify at least one certificate file or directory"
      validate_profile_name "$profile"
      local p
      for p in "$@"; do
        import_cert_path_to_profile "$profile" "$p"
      done
      rebuild_profile_certs "$profile"
      ;;
    export-os) cmd_cert_export_os "$@" ;;
    rebuild)
      local profile="${1:-}"
      [ -n "$profile" ] || profile=$(resolve_default_profile_name 2>/dev/null || true)
      [ -n "$profile" ] || die "Usage: proxyset cert rebuild <profile>"
      rebuild_profile_certs "$profile"
      ;;
    list)      cmd_cert_list "$@" ;;
    uninstall) uninstall_os_certs "${1:-}" ;;
    *)         die "Unknown cert subcommand: $sub" ;;
  esac
}

cmd_init() {
  local profile="${1:-default}"
  validate_profile_name "$profile"
  reset_profile_vars
  PROF_NAME="$profile"

  printf '=== proxyset interactive setup (profile: %s) ===\n' "$profile"
  local ans=""
  printf 'HTTP proxy URL (e.g. http://proxy.corp.local:8080, blank for none): '
  IFS= read -r ans || ans=""
  PROF_HTTP_PROXY=$(normalize_proxy_url "$ans")

  printf 'HTTPS proxy URL [default: %s]: ' "${PROF_HTTP_PROXY:-none}"
  IFS= read -r ans || ans=""
  if [ -n "$ans" ]; then
    PROF_HTTPS_PROXY=$(normalize_proxy_url "$ans")
  else
    PROF_HTTPS_PROXY="$PROF_HTTP_PROXY"
  fi

  printf 'NO_PROXY bypass list [default: localhost,127.0.0.1,::1]: '
  IFS= read -r ans || ans=""
  [ -n "$ans" ] && PROF_NO_PROXY="$ans"

  printf 'Local CA cert file(s) or directory (comma-separated, blank if none): '
  IFS= read -r ans || ans=""
  PROF_CERT_FILES="$ans"

  printf 'Auto-extract MITM/self-signed CA from HTTPS URL (e.g. https://registry.npmjs.org, blank to skip): '
  IFS= read -r ans || ans=""
  PROF_CERT_EXTRACT_URL="$ans"

  printf 'Targets [default: all]: '
  IFS= read -r ans || ans=""
  [ -n "$ans" ] && PROF_TARGETS="$ans"

  printf 'Enable auto-switch when this proxy TCP endpoint is reachable? [y/N]: '
  IFS= read -r ans || ans=""
  case "$ans" in
    y|Y|yes|YES) PROF_DETECT_PROXY_REACHABLE="true" ;;
    *)           PROF_DETECT_PROXY_REACHABLE="false" ;;
  esac

  save_profile_vars "$profile"
  if [ -n "$PROF_CERT_FILES" ]; then
    local old_ifs="$IFS" cp
    IFS=','
    for cp in $PROF_CERT_FILES; do
      IFS="$old_ifs"
      cp=$(trim "$cp")
      [ -n "$cp" ] && import_cert_path_to_profile "$profile" "$cp"
    done
    IFS="$old_ifs"
    rebuild_profile_certs "$profile"
  fi
  log_ok "Profile '$profile' saved."

  if confirm_prompt "Apply profile '$profile' now? [Y/n]" "Y"; then
    cmd_on "$profile"
  fi
}

# ------------------------------------------------------------------------------
# Auto-Detection & OS Hooks
# ------------------------------------------------------------------------------
get_current_ssid() {
  if [ "$OS_TYPE" = "darwin" ]; then
    local dev=""
    dev=$(networksetup -listallhardwareports 2>/dev/null | awk '/Hardware Port: Wi-Fi/{f=1} f && /Device:/{print $2; exit}')
    if [ -n "$dev" ]; then
      local ssid=""
      ssid=$(ipconfig getsummary "$dev" 2>/dev/null | awk -F' : ' '/^[[:space:]]*SSID[[:space:]]*:/{print $2; exit}' || true)
      if [ -z "$ssid" ] || [ "$ssid" = "<redacted>" ]; then
        ssid=$(networksetup -getairportnetwork "$dev" 2>/dev/null | sed 's/^Current Wi-Fi Network: //' | grep -v "You are not associated" || true)
      fi
      printf '%s' "$ssid"
    fi
  elif [ "$OS_TYPE" = "linux" ]; then
    if has_cmd nmcli; then
      nmcli -t -f active,ssid dev wifi 2>/dev/null | awk -F: '$1=="yes"{print $2; exit}' || true
    elif has_cmd iwgetid; then
      iwgetid -r 2>/dev/null || true
    fi
  fi
}

get_current_gateway() {
  if [ "$OS_TYPE" = "darwin" ]; then
    route -n get default 2>/dev/null | awk '/gateway:/{print $2; exit}' || true
  elif [ "$OS_TYPE" = "linux" ]; then
    if has_cmd ip; then
      ip route show default 2>/dev/null | awk '/default/{print $3; exit}' || true
    fi
  fi
}

get_current_dns_domains() {
  if [ -r /etc/resolv.conf ]; then
    awk '/^(search|domain)[[:space:]]+/{for(i=2;i<=NF;i++) printf "%s ", $i}' /etc/resolv.conf 2>/dev/null || true
  fi
}

test_tcp_reachable() {
  local host="$1" port="$2"
  [ -n "$host" ] && [ -n "$port" ] || return 1
  if has_cmd python3; then
    python3 - "$host" "$port" <<'PYEOF' >/dev/null 2>&1
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5):
        sys.exit(0)
except Exception:
    sys.exit(1)
PYEOF
    return $?
  fi
  if has_cmd nc; then
    nc -z -w 2 "$host" "$port" >/dev/null 2>&1
    return $?
  fi
  return 1
}

csv_contains_ci() {
  local csv="$1" needle="$2"
  [ -n "$csv" ] && [ -n "$needle" ] || return 1
  local n_low item
  n_low=$(to_lower "$needle")
  local old_ifs="$IFS"
  IFS=','
  for item in $csv; do
    IFS="$old_ifs"
    item=$(to_lower "$(trim "$item")")
    [ -z "$item" ] && continue
    if [ "$item" = "$n_low" ]; then
      return 0
    fi
  done
  IFS="$old_ifs"
  return 1
}

cmd_auto() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=1; shift ;;
      --quiet)   QUIET=1; shift ;;
      *)         die "Unknown option for auto: $1" ;;
    esac
  done

  local cur_ssid cur_gw cur_dns
  cur_ssid=$(get_current_ssid 2>/dev/null || true)
  cur_gw=$(get_current_gateway 2>/dev/null || true)
  cur_dns=$(get_current_dns_domains 2>/dev/null || true)

  # Build priority-sorted profile list
  local sorted_list="" p
  sorted_list=$(while IFS= read -r p; do
    [ -z "$p" ] && continue
    load_profile "$p"
    printf '%05d %s\n' "${PROF_DETECT_PRIORITY:-50}" "$p"
  done <<EOF | sort -n | awk '{print $2}'
$(list_profile_names)
EOF
)

  local matched_profile=""
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    load_profile "$p"

    local has_rule=0 ok=1
    if [ -n "$PROF_DETECT_SSIDS" ]; then
      has_rule=1
      csv_contains_ci "$PROF_DETECT_SSIDS" "$cur_ssid" || ok=0
    fi
    if [ "$ok" -eq 1 ] && [ -n "$PROF_DETECT_GATEWAYS" ]; then
      has_rule=1
      csv_contains_ci "$PROF_DETECT_GATEWAYS" "$cur_gw" || ok=0
    fi
    if [ "$ok" -eq 1 ] && [ -n "$PROF_DETECT_DNS_SUFFIXES" ]; then
      has_rule=1
      local dns_match=0 d
      for d in $cur_dns; do
        if csv_contains_ci "$PROF_DETECT_DNS_SUFFIXES" "$d"; then
          dns_match=1
          break
        fi
      done
      [ "$dns_match" -eq 1 ] || ok=0
    fi
    if [ "$ok" -eq 1 ] && [ "$PROF_DETECT_PROXY_REACHABLE" = "true" ]; then
      has_rule=1
      local check_url="${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}"
      if [ -n "$check_url" ] && parse_proxy_url "$check_url"; then
        test_tcp_reachable "$PARSED_HOST" "$PARSED_PORT" || ok=0
      else
        ok=0
      fi
    fi

    if [ "$has_rule" -eq 1 ] && [ "$ok" -eq 1 ]; then
      matched_profile="$p"
      break
    fi
  done <<EOF
$sorted_list
EOF

  load_state
  if [ -n "$matched_profile" ]; then
    if [ "$STATE_ACTIVE_PROFILE" = "$matched_profile" ]; then
      log_ok "Auto-detect: profile '$matched_profile' already active."
    else
      log_info "Auto-detect matched profile '$matched_profile'."
      ASSUME_YES=1
      cmd_on "$matched_profile"
    fi
  else
    if [ -n "$STATE_ACTIVE_PROFILE" ]; then
      log_info "Auto-detect: no profile matched current network; switching OFF."
      cmd_off
    else
      log_ok "Auto-detect: no profile matched; staying OFF."
    fi
  fi
}

resolve_self_path() {
  local src="$0"
  if has_cmd realpath; then
    realpath "$src" 2>/dev/null && return 0
  fi
  local dir
  dir=$(cd "$(dirname "$src")" 2>/dev/null && pwd)
  printf '%s/%s' "$dir" "$(basename "$src")"
}

cmd_auto_hook() {
  local sub="${1:-status}"
  local self_bin
  self_bin=$(resolve_self_path)
  if [ "$OS_TYPE" = "darwin" ]; then
    local plist="$HOME/Library/LaunchAgents/com.proxyset.auto.plist"
    case "$sub" in
      install)
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would install LaunchAgent $plist"
          return 0
        fi
        local tmp
        tmp=$(make_temp_file)
        cat > "$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.proxyset.auto</string>
  <key>ProgramArguments</key>
  <array>
    <string>$self_bin</string>
    <string>auto</string>
    <string>--quiet</string>
  </array>
  <key>WatchPaths</key>
  <array>
    <string>/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist</string>
    <string>/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
EOF
        write_file_atomic "$plist" "$tmp" "644"
        launchctl unload "$plist" >/dev/null 2>&1 || true
        launchctl load "$plist" >/dev/null 2>&1 || log_warn "launchctl load failed for $plist"
        log_ok "Installed macOS LaunchAgent hook: $plist"
        ;;
      uninstall)
        if [ -f "$plist" ]; then
          [ "$DRY_RUN" -eq 1 ] && { log_dry "Would remove $plist"; return 0; }
          launchctl unload "$plist" >/dev/null 2>&1 || true
          rm -f "$plist"
          log_ok "Uninstalled macOS LaunchAgent hook"
        else
          log_info "Hook is not installed."
        fi
        ;;
      status)
        if [ -f "$plist" ]; then
          log_ok "Installed: $plist"
        else
          log_info "Not installed ($plist)"
        fi
        ;;
      *) die "Usage: proxyset auto-hook [install|uninstall|status]" ;;
    esac
  elif [ "$OS_TYPE" = "linux" ]; then
    local udir="$HOME/.config/systemd/user"
    local svc="$udir/proxyset-auto.service"
    local tmr="$udir/proxyset-auto.timer"
    case "$sub" in
      install)
        if [ "$DRY_RUN" -eq 1 ]; then
          log_dry "Would install systemd user units in $udir"
          return 0
        fi
        local tmp_s tmp_t
        tmp_s=$(make_temp_file)
        tmp_t=$(make_temp_file)
        cat > "$tmp_s" <<EOF
[Unit]
Description=proxyset auto network switch

[Service]
Type=oneshot
ExecStart=$self_bin auto --quiet
EOF
        cat > "$tmp_t" <<EOF
[Unit]
Description=Run proxyset auto periodically

[Timer]
OnBootSec=10s
OnUnitActiveSec=30s

[Install]
WantedBy=timers.target
EOF
        write_file_atomic "$svc" "$tmp_s" "644"
        write_file_atomic "$tmr" "$tmp_t" "644"
        if has_cmd systemctl; then
          systemctl --user daemon-reload >/dev/null 2>&1 || true
          systemctl --user enable --now proxyset-auto.timer >/dev/null 2>&1 || true
        fi
        log_ok "Installed Linux systemd user auto-hook"
        ;;
      uninstall)
        [ "$DRY_RUN" -eq 1 ] && { log_dry "Would remove $svc and $tmr"; return 0; }
        if has_cmd systemctl; then
          systemctl --user disable --now proxyset-auto.timer >/dev/null 2>&1 || true
        fi
        rm -f "$svc" "$tmr"
        log_ok "Uninstalled Linux systemd user auto-hook"
        ;;
      status)
        [ -f "$tmr" ] && log_ok "Installed: $tmr" || log_info "Not installed ($tmr)"
        ;;
      *) die "Usage: proxyset auto-hook [install|uninstall|status]" ;;
    esac
  fi
}

# ------------------------------------------------------------------------------
# Shell Integration & WSL Windows Import
# ------------------------------------------------------------------------------
cmd_init_shell() {
  local self_bin
  self_bin=$(resolve_self_path)
  local block_tmp
  block_tmp=$(make_temp_file)
  cat > "$block_tmp" <<EOF
export PROXYSET_HOME="\${PROXYSET_HOME:-$PROXYSET_HOME}"
proxyset() {
  local _ps_rc=0
  local _ps_sync=1
  local _ps_cmd="\${1:-}"
  case "\$_ps_cmd" in
    on|off|auto|restore) ;;
    *) _ps_sync=0 ;;
  esac
  local _ps_arg
  for _ps_arg in "\$@"; do
    case "\$_ps_arg" in
      --dry-run|-h|--help|--version) _ps_sync=0 ;;
    esac
  done
  PROXYSET_SHELL_WRAPPED=1 "$self_bin" "\$@" || _ps_rc=\$?
  if [ \$_ps_rc -eq 0 ] && [ \$_ps_sync -eq 1 ] && [ -f "\$PROXYSET_HOME/env.sh" ]; then
    . "\$PROXYSET_HOME/env.sh"
  fi
  return \$_ps_rc
}
if [ -f "\$PROXYSET_HOME/env.sh" ]; then
  . "\$PROXYSET_HOME/env.sh"
fi
EOF
  local block
  block=$(cat "$block_tmp")

  local rc updated=0
  for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
    if [ -f "$rc" ] || [ "$rc" = "$HOME/.zshrc" ] && [ "$OS_TYPE" = "darwin" ]; then
      update_managed_block "$rc" "$block"
      updated=1
      [ "$DRY_RUN" -eq 0 ] && log_ok "Updated shell integration in $rc"
    fi
  done
  if [ "$updated" -eq 0 ]; then
    update_managed_block "$HOME/.bashrc" "$block"
    [ "$DRY_RUN" -eq 0 ] && log_ok "Updated shell integration in $HOME/.bashrc"
  fi
}

cmd_uninstall_shell() {
  local rc
  for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; do
    if [ -f "$rc" ]; then
      update_managed_block "$rc" ""
      [ "$DRY_RUN" -eq 0 ] && log_ok "Removed shell integration from $rc"
    fi
  done
}

cmd_import_windows() {
  local profile="${1:-windows-host}"
  validate_profile_name "$profile"
  has_cmd powershell.exe || die "powershell.exe not found (command is intended for WSL)"

  local ps_out
  ps_out=$(powershell.exe -NoProfile -NonInteractive -Command '
    $s = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if ($s -and $s.ProxyEnable -eq 1) {
      Write-Output ("PROXY=" + $s.ProxyServer)
      Write-Output ("BYPASS=" + $s.ProxyOverride)
    }
  ' 2>/dev/null | tr -d '\r')

  local w_proxy="" w_bypass="" line
  while IFS= read -r line; do
    case "$line" in
      PROXY=*)  w_proxy="${line#PROXY=}" ;;
      BYPASS=*) w_bypass="${line#BYPASS=}" ;;
    esac
  done <<EOF
$ps_out
EOF
  [ -n "$w_proxy" ] || log_warn "Windows WinINET proxy is currently disabled or empty."

  local norm_np="localhost,127.0.0.1,::1"
  if [ -n "$w_bypass" ]; then
    norm_np=$(printf '%s' "$w_bypass" | sed 's/;/,/g; s/<local>//g; s/,,*/,/g; s/^,//; s/,$//')
  fi

  reset_profile_vars
  PROF_NAME="$profile"
  PROF_HTTP_PROXY=$(normalize_proxy_url "$w_proxy")
  PROF_HTTPS_PROXY="$PROF_HTTP_PROXY"
  PROF_NO_PROXY="$norm_np"
  save_profile_vars "$profile"
  log_ok "Imported Windows proxy configuration into WSL profile '$profile'"
}

# ------------------------------------------------------------------------------
# Diagnostics: status & doctor
# ------------------------------------------------------------------------------
cmd_status() {
  load_state
  local ssid gw
  ssid=$(get_current_ssid 2>/dev/null || true)
  gw=$(get_current_gateway 2>/dev/null || true)

  printf 'proxyset v%s (%s%s)\n' "$PROXYSET_VERSION" "$OS_TYPE" "$([ "$IS_WSL" -eq 1 ] && echo '/WSL' || echo '')"
  printf 'Home           : %s\n' "$PROXYSET_HOME"
  printf 'Network        : SSID=%s, Gateway=%s\n' "${ssid:-none}" "${gw:-none}"

  if [ -z "$STATE_ACTIVE_PROFILE" ]; then
    printf 'Active Profile : OFF\n'
    printf 'Shell Env      : HTTP_PROXY=%s HTTPS_PROXY=%s\n' "${HTTP_PROXY:-unset}" "${HTTPS_PROXY:-unset}"
    return 0
  fi

  load_profile "$STATE_ACTIVE_PROFILE"
  printf 'Active Profile : %s (applied %s)\n' "$STATE_ACTIVE_PROFILE" "$STATE_APPLIED_AT"
  printf 'Targets        : %s\n' "$STATE_APPLIED_TARGETS"
  printf 'HTTP Proxy     : %s\n' "$(mask_proxy_url "$PROF_HTTP_PROXY")"
  printf 'HTTPS Proxy    : %s\n' "$(mask_proxy_url "$PROF_HTTPS_PROXY")"
  printf 'NO_PROXY       : %s\n' "$PROF_NO_PROXY"
  printf 'Shell Sync     : HTTP_PROXY=%s\n' "$(mask_proxy_url "${HTTP_PROXY:-unset}")"

  local src_dir
  src_dir="$(cert_dir_for "$STATE_ACTIVE_PROFILE")/source"
  local ccount=0 min_days=99999 f d
  if [ -d "$src_dir" ]; then
    for f in "$src_dir"/*.pem; do
      [ -e "$f" ] || continue
      ccount=$((ccount + 1))
      d=$(cert_days_remaining "$f" 2>/dev/null || echo "99999")
      if [ "$d" -lt "$min_days" ] 2>/dev/null; then
        min_days="$d"
      fi
    done
  fi
  if [ "$ccount" -gt 0 ]; then
    printf 'Certificates   : %d cert(s), min %s days remaining\n' "$ccount" "$min_days"
  else
    printf 'Certificates   : none\n'
  fi
}

cmd_doctor() {
  local test_url="https://example.com"
  while [ $# -gt 0 ]; do
    case "$1" in
      --url)     test_url="${2:-}"; shift 2 ;;
      --offline) OFFLINE_MODE=1; shift ;;
      *)         die "Unknown option for doctor: $1" ;;
    esac
  done

  local fails=0 warns=0
  doc_pass() { printf '  %s %s\n' "$(color_wrap '32' '[PASS]')" "$*"; }
  doc_warn() { warns=$((warns + 1)); printf '  %s %s\n' "$(color_wrap '33' '[WARN]')" "$*"; }
  doc_fail() { fails=$((fails + 1)); printf '  %s %s\n' "$(color_wrap '31' '[FAIL]')" "$*"; }

  load_state
  printf 'Running proxyset doctor (state: %s)...\n' "${STATE_ACTIVE_PROFILE:-OFF}"

  # 1. Check active profile & env sync
  if [ -n "$STATE_ACTIVE_PROFILE" ]; then
    load_profile "$STATE_ACTIVE_PROFILE"
    if [ "${HTTP_PROXY:-}" = "$PROF_HTTP_PROXY" ] && [ "${HTTPS_PROXY:-}" = "$PROF_HTTPS_PROXY" ]; then
      doc_pass "Shell env vars match active profile '$STATE_ACTIVE_PROFILE'"
    else
      doc_warn "Shell env vars differ from active profile (run: eval \"\$(proxyset env)\")"
    fi
    if [ "${HTTP_PROXY:-}" != "${http_proxy:-}" ] || [ "${HTTPS_PROXY:-}" != "${https_proxy:-}" ]; then
      doc_warn "Uppercase/lowercase proxy env vars differ (HTTP_PROXY vs http_proxy)"
    fi

    # 2. Check certificates & expiry
    local cdir extra_pem bundle_pem src_dir
    cdir=$(cert_dir_for "$STATE_ACTIVE_PROFILE")
    extra_pem="$cdir/extra-ca.pem"
    bundle_pem="$cdir/ca-bundle.pem"
    src_dir="$cdir/source"
    if [ -d "$src_dir" ]; then
      local f days
      for f in "$src_dir"/*.pem; do
        [ -e "$f" ] || continue
        days=$(cert_days_remaining "$f" 2>/dev/null || echo "999")
        if [ "$days" -lt 0 ] 2>/dev/null; then
          doc_fail "Certificate expired ($days days): $(cert_subject "$f")"
        elif [ "$days" -lt 30 ] 2>/dev/null; then
          doc_warn "Certificate expires soon ($days days): $(cert_subject "$f")"
        else
          doc_pass "Certificate valid ($days days remaining): $(cert_subject "$f")"
        fi
      done
    fi
    if [ -s "$extra_pem" ]; then
      [ -s "$bundle_pem" ] && doc_pass "Combined CA bundle present: $bundle_pem" || doc_fail "Missing combined CA bundle: $bundle_pem"
    fi

    # 3. Proxy TCP reachability
    local pcheck="${PROF_HTTPS_PROXY:-$PROF_HTTP_PROXY}"
    if [ -n "$pcheck" ] && parse_proxy_url "$pcheck"; then
      if test_tcp_reachable "$PARSED_HOST" "$PARSED_PORT"; then
        doc_pass "Proxy TCP reachable: ${PARSED_HOST_BRACKETED}:${PARSED_PORT}"
      else
        doc_fail "Proxy TCP unreachable: ${PARSED_HOST_BRACKETED}:${PARSED_PORT}"
      fi
    fi
  else
    doc_pass "proxyset is currently OFF (no active profile)"
  fi

  # 4. Live HTTPS verification checks (sourced with env.sh if active so doctor validates profile config directly)
  if [ "$OFFLINE_MODE" -eq 0 ]; then
    (
      if [ -n "$STATE_ACTIVE_PROFILE" ] && [ -f "$PROXYSET_HOME/env.sh" ]; then
        # shellcheck disable=SC1090
        . "$PROXYSET_HOME/env.sh"
      fi
      exit_fails=0
      if has_cmd curl; then
        if curl -fsSL --max-time 8 -o /dev/null "$test_url" 2>/dev/null; then
          doc_pass "curl HTTPS OK ($test_url)"
        else
          doc_fail "curl HTTPS failed ($test_url)"
          exit_fails=$((exit_fails + 1))
        fi
      fi
      if has_cmd python3; then
        if python3 - "$test_url" <<'PYEOF' >/dev/null 2>&1
import urllib.request, sys
urllib.request.urlopen(sys.argv[1], timeout=8).read(128)
PYEOF
        then
          doc_pass "python3 urllib HTTPS OK ($test_url)"
        else
          doc_fail "python3 urllib HTTPS failed ($test_url)"
          exit_fails=$((exit_fails + 1))
        fi
      fi
      if has_cmd node; then
        local penv="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
        if [ -n "$penv" ]; then
          if node -e "
            const http = require('http'), tls = require('tls'), u = new URL(process.argv[1]), p = new URL(process.argv[2]);
            const headers = {};
            if (p.username || p.password) {
              headers['Proxy-Authorization'] = 'Basic ' + Buffer.from(decodeURIComponent(p.username) + ':' + decodeURIComponent(p.password)).toString('base64');
            }
            const req = http.request({host:p.hostname, port:p.port||8080, method:'CONNECT', path:u.hostname+':'+(u.port||443), headers});
            req.on('connect', (res, sock) => {
              if (res.statusCode !== 200) process.exit(1);
              const s = tls.connect({socket: sock, servername: u.hostname}, () => { s.end(); process.exit(0); });
              s.on('error', () => process.exit(1));
            });
            req.on('error', () => process.exit(1));
            req.setTimeout(6000, () => process.exit(1));
            req.end();
          " "$test_url" "$penv" >/dev/null 2>&1; then
            doc_pass "node TLS + NODE_EXTRA_CA_CERTS OK ($test_url)"
          else
            doc_fail "node HTTPS/TLS verification failed ($test_url)"
            exit_fails=$((exit_fails + 1))
          fi
        elif node -e "fetch(process.argv[1]).then(r=>{if(!r.ok && r.status>=500) process.exit(1); process.exit(0)}).catch(()=>process.exit(1))" "$test_url" >/dev/null 2>&1; then
          doc_pass "node fetch HTTPS OK ($test_url)"
        else
          doc_fail "node HTTPS/TLS verification failed ($test_url)"
          exit_fails=$((exit_fails + 1))
        fi
      fi
      exit "$exit_fails"
    )
    local sub_rc=$?
    if [ "$sub_rc" -gt 0 ]; then
      fails=$((fails + sub_rc))
    fi
    if has_cmd git; then
      doc_pass "git configured (http.proxy=$(mask_proxy_url "$(git config --global --get http.proxy 2>/dev/null || echo unset)"))"
    fi
  fi

  printf 'Summary: %d pass/info, %d warning(s), %d failure(s)\n' "$((fails == 0 ? 1 : 0))" "$warns" "$fails"
  [ "$fails" -eq 0 ]
}

# ------------------------------------------------------------------------------
# Help & Main Dispatch
# ------------------------------------------------------------------------------
print_help() {
  cat <<EOF
proxyset v${PROXYSET_VERSION} - Cross-platform HTTP/HTTPS proxy & custom CA setup tool

Usage:
  proxyset <command> [options]

Commands:
  init [profile]                    Interactive setup wizard
  on [profile] [options]            Enable proxy & certificate config
  off [options]                     Disable proxy & restore baseline settings
  status                            Show current proxy, cert, and network status
  doctor [--url <url>] [--offline]  Diagnose proxy, CA chain, and live HTTPS tools
  auto [--dry-run] [--quiet]        Auto-detect network & switch profile
  auto-hook <install|uninstall|status>  Manage OS network-change auto-switch hook

  profile save <name> [options]     Save a reusable profile
  profile list                      List saved profiles
  profile show <name>               Show profile details (passwords masked)
  profile delete <name>             Delete profile and its stored certs

  cert extract [options]            Extract untrusted CA/self-signed chain from HTTPS endpoint
  cert import <profile> <path...>   Import local .pem/.crt/.cer/.der certs or directory
  cert export-os <profile> --match <regex>  Export matching OS keychain certs
  cert rebuild <profile>            Rebuild extra-ca.pem, ca-bundle.pem, and Java cacerts.jks
  cert list [profile]               List certificates in profile
  cert uninstall [profile]          Remove proxyset-installed certs from OS trust store

  env [--shell sh|bash|zsh|fish]    Print shell export/unset script
  init-shell                        Add shell wrapper to ~/.zshrc / ~/.bashrc
  uninstall-shell                   Remove shell wrapper from rc files
  restore [baseline|<id>]           Restore configuration snapshot
  backups                           List available configuration backups
  import-windows [profile]          Import Windows WinINET proxy into WSL profile

Global Options:
  --dry-run   Preview changes without modifying system or files
  --yes, -y   Skip interactive confirmation prompts
  --quiet     Minimal output
  --verbose   Verbose debug output
  --no-color  Disable ANSI colors
  --version   Print version
  --help, -h  Show this help
EOF
}

main() {
  local args=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run)  DRY_RUN=1; shift ;;
      --yes|-y)   ASSUME_YES=1; shift ;;
      --quiet)    QUIET=1; shift ;;
      --verbose)  VERBOSE=1; shift ;;
      --no-color) NO_COLOR=1; shift ;;
      --version)  printf 'proxyset %s\n' "$PROXYSET_VERSION"; return 0 ;;
      --help|-h)
        if [ "${#args[@]}" -eq 0 ]; then
          print_help
          return 0
        fi
        args[${#args[@]}]="$1"
        shift
        ;;
      *)
        args[${#args[@]}]="$1"
        shift
        ;;
    esac
  done

  if [ "${#args[@]}" -eq 0 ]; then
    print_help
    return 0
  fi

  local cmd="${args[0]}"
  local rest=()
  if [ "${#args[@]}" -gt 1 ]; then
    rest=("${args[@]:1}")
  fi

  case "$cmd" in
    init)            cmd_init ${rest[@]+"${rest[@]}"} ;;
    on)              cmd_on ${rest[@]+"${rest[@]}"} ;;
    off)             cmd_off ${rest[@]+"${rest[@]}"} ;;
    status)          cmd_status ;;
    doctor)          cmd_doctor ${rest[@]+"${rest[@]}"} ;;
    auto)            cmd_auto ${rest[@]+"${rest[@]}"} ;;
    auto-hook)       cmd_auto_hook ${rest[@]+"${rest[@]}"} ;;
    profile)         cmd_profile ${rest[@]+"${rest[@]}"} ;;
    cert)            cmd_cert ${rest[@]+"${rest[@]}"} ;;
    env)             cmd_env ${rest[@]+"${rest[@]}"} ;;
    init-shell)      cmd_init_shell ;;
    uninstall-shell) cmd_uninstall_shell ;;
    restore)         cmd_restore ${rest[@]+"${rest[@]}"} ;;
    backups)         cmd_backups ;;
    import-windows)  cmd_import_windows ${rest[@]+"${rest[@]}"} ;;
    help)            print_help ;;
    *)               die "Unknown command '$cmd'. Run 'proxyset --help' for usage." ;;
  esac
}

main "$@"
