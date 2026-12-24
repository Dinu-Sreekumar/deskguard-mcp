#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${DESKGUARD_INSTALL_DIR:-$HOME/.local/share/deskguard-mcp}"
REPO_URL="${DESKGUARD_REPO_URL:-https://github.com/Dinu-Sreekumar/deskguard-mcp.git}"

fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

if ! command -v git >/dev/null 2>&1; then
  fail "git is required but not found. Install git (e.g. apt install git, dnf install git, or brew install git) and re-run."
fi

if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 (>= 3.12) is required but not found. Install Python 3.12+ (e.g. apt install python3 python3-venv, dnf install python3, or brew install python@3.12) and re-run."
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
  found_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
  fail "Python >= 3.12 is required (found ${found_ver}). Install Python 3.12+ and re-run."
fi

if [ -e "$INSTALL_DIR" ]; then
  if [ -d "$INSTALL_DIR/.git" ]; then
    printf 'Updating existing DeskGuard-MCP repository at %s...\n' "$INSTALL_DIR"
    git -C "$INSTALL_DIR" pull --ff-only
  else
    fail "$INSTALL_DIR already exists and is not a git repository. Set DESKGUARD_INSTALL_DIR to an empty path and re-run."
  fi
else
  printf 'Cloning DeskGuard-MCP into %s...\n' "$INSTALL_DIR"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

printf 'Installing dependencies (no sudo required)...\n'
python3 "$INSTALL_DIR/scripts/dev.py" install

if [ ! -f "$INSTALL_DIR/.env" ] && [ -f "$INSTALL_DIR/.env.example" ]; then
  cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env"
  printf 'Created %s/.env from .env.example\n' "$INSTALL_DIR"
fi

printf 'Running DeskGuard pre-flight checks...\n'
python3 "$INSTALL_DIR/scripts/dev.py" doctor

printf '\nDeskGuard-MCP is installed at: %s\n' "$INSTALL_DIR"
printf 'Next step:\n  cd "%s" && python3 scripts/dev.py demo\n' "$INSTALL_DIR"
