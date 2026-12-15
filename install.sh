#!/usr/bin/env bash
# proxyset installer & uninstaller for macOS / Linux / WSL

set -euo pipefail

DEFAULT_RAW_URL="https://raw.githubusercontent.com/sourjest/proxyset/main/proxyset.sh"
PROXYSET_RAW_URL="${PROXYSET_RAW_URL:-$DEFAULT_RAW_URL}"
INSTALL_DIR="${PROXYSET_INSTALL_DIR:-$HOME/.local/bin}"
DO_UNINSTALL=0
NO_SHELL_INIT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall)     DO_UNINSTALL=1; shift ;;
    --no-shell-init) NO_SHELL_INIT=1; shift ;;
    --prefix)        INSTALL_DIR="${2:-}"; shift 2 ;;
    --url)           PROXYSET_RAW_URL="${2:-}"; shift 2 ;;
    -h|--help)
      cat <<EOF
Usage: install.sh [options]
  --prefix <dir>     Install directory (default: ~/.local/bin)
  --url <raw-url>    Source URL for proxyset.sh
  --no-shell-init    Skip adding shell wrapper to ~/.zshrc / ~/.bashrc
  --uninstall        Remove installed proxyset binary and shell wrapper
EOF
      exit 0
      ;;
    *)
      printf '[ERR] Unknown option: %s\n' "$1" >&2
      exit 1
      ;;
  esac
done

TARGET_BIN="$INSTALL_DIR/proxyset"

if [ "$DO_UNINSTALL" -eq 1 ]; then
  if [ -x "$TARGET_BIN" ]; then
    "$TARGET_BIN" uninstall-shell || true
    rm -f "$TARGET_BIN"
    printf '[OK] Removed %s\n' "$TARGET_BIN"
  else
    printf '[INFO] %s is not installed.\n' "$TARGET_BIN"
  fi
  exit 0
fi

mkdir -p "$INSTALL_DIR"

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fi

if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/proxyset.sh" ]; then
  cp "$SCRIPT_DIR/proxyset.sh" "$TARGET_BIN"
  printf '[OK] Installed proxyset from local source -> %s\n' "$TARGET_BIN"
else
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$PROXYSET_RAW_URL" -o "$TARGET_BIN"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TARGET_BIN" "$PROXYSET_RAW_URL"
  else
    printf '[ERR] curl or wget is required to download proxyset.sh\n' >&2
    exit 1
  fi
  printf '[OK] Downloaded proxyset -> %s\n' "$TARGET_BIN"
fi

chmod 755 "$TARGET_BIN"

if [ "$NO_SHELL_INIT" -eq 0 ]; then
  "$TARGET_BIN" init-shell
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    printf '[INFO] Add %s to your PATH (for example: export PATH="%s:$PATH")\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac

printf '[OK] Installation complete. Restart your shell or run: source ~/.zshrc (or ~/.bashrc)\n'
