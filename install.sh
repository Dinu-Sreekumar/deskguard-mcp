#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${DESKGUARD_INSTALL_DIR:-$HOME/.local/share/deskguard-mcp}"
REPO_URL="${DESKGUARD_REPO_URL:-https://github.com/Dinu-Sreekumar/deskguard-mcp.git}"

fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

prompt_yes_no() {
  local prompt="$1"
  local reply=""
  if ! (exec </dev/tty) 2>/dev/null; then
    return 2
  fi
  printf '%s ' "$prompt" >/dev/tty
  if ! IFS= read -r reply </dev/tty; then
    return 1
  fi
  case "$reply" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

find_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
    return 0
  fi
  if [ -x "$HOME/.local/bin/uv" ]; then
    printf '%s\n' "$HOME/.local/bin/uv"
    return 0
  fi
  return 1
}

if ! command -v git >/dev/null 2>&1; then
  fail "git is required but not found. Install git (e.g. apt install git, dnf install git, or brew install git) and re-run."
fi

USE_UV_VENV=0
UV_BIN=""
PY_EXE=""
FOUND_PY_VER=""

if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
    PY_EXE="python3"
  else
    FOUND_PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
  fi
fi

if [ -z "$PY_EXE" ]; then
  if [ -n "$FOUND_PY_VER" ]; then
    printf 'Python >= 3.12 is required (found %s).\n' "$FOUND_PY_VER"
  else
    printf 'Python >= 3.12 is required, but python3 was not found.\n'
  fi

  if UV_BIN="$(find_uv)"; then
    printf '\nManual command:\n  uv python install 3.12\n\n'
    rc=0
    prompt_yes_no "Install Python 3.12 automatically via uv? [y/N]" || rc=$?
    if [ "$rc" -eq 2 ]; then
      printf 'No interactive terminal detected. Run the command above manually and re-run this installer.\n'
      exit 0
    elif [ "$rc" -ne 0 ]; then
      printf 'Aborted without making any changes.\n'
      exit 0
    fi
    "$UV_BIN" python install 3.12
    USE_UV_VENV=1
  else
    printf 'To install Python 3.12 without sudo through the terminal, uv is needed.\n'
    printf '\nManual commands:\n'
    printf '  uv:      curl -LsSf https://astral.sh/uv/install.sh | sh\n'
    printf '           uv python install 3.12\n'
    printf '  Fedora:  sudo dnf install python3.12\n'
    printf '  Ubuntu:  sudo apt install python3.12 python3.12-venv\n'
    printf '  macOS:   brew install python@3.12\n\n'
    rc=0
    prompt_yes_no "Install uv and Python 3.12 automatically into ~/.local/bin? [y/N]" || rc=$?
    if [ "$rc" -eq 2 ]; then
      printf 'No interactive terminal detected. Run one of the manual commands above and re-run this installer.\n'
      exit 0
    elif [ "$rc" -ne 0 ]; then
      printf 'Aborted without making any changes.\n'
      exit 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
      fail "curl is required to install uv automatically. Install curl or Python 3.12 manually and re-run."
    fi
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
    UV_BIN="$(find_uv)" || fail "uv was installed, but could not be found in PATH or $HOME/.local/bin."
    "$UV_BIN" python install 3.12
    USE_UV_VENV=1
  fi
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

if [ "$USE_UV_VENV" -eq 1 ]; then
  if [ ! -d "$INSTALL_DIR/.venv" ]; then
    printf 'Creating Python 3.12 virtual environment with uv...\n'
    "$UV_BIN" venv --python 3.12 --seed "$INSTALL_DIR/.venv"
  fi
  PY_EXE="$INSTALL_DIR/.venv/bin/python"
fi

printf 'Installing dependencies (no sudo required)...\n'
"$PY_EXE" "$INSTALL_DIR/scripts/dev.py" install

MARKER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/deskguard"
MARKER_FILE="$MARKER_DIR/install_dir"
mkdir -p "$MARKER_DIR"
chmod 700 "$MARKER_DIR" 2>/dev/null || true
RESOLVED_INSTALL_DIR="$("$PY_EXE" "$INSTALL_DIR/scripts/dev.py" install-dir 2>/dev/null || printf '%s' "$INSTALL_DIR")"
printf '%s\n' "$RESOLVED_INSTALL_DIR" > "$MARKER_FILE"
chmod 600 "$MARKER_FILE" 2>/dev/null || true

if [ ! -f "$INSTALL_DIR/.env" ] && [ -f "$INSTALL_DIR/.env.example" ]; then
  cp "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env"
  printf 'Created %s/.env from .env.example\n' "$INSTALL_DIR"
fi

printf 'Running DeskGuard pre-flight checks...\n'
"$PY_EXE" "$INSTALL_DIR/scripts/dev.py" doctor

printf '\nDeskGuard-MCP is installed at: %s\n' "$INSTALL_DIR"
if [ "$USE_UV_VENV" -eq 1 ]; then
  printf 'Next step:\n  cd "%s" && .venv/bin/python scripts/dev.py demo\n' "$INSTALL_DIR"
else
  printf 'Next step:\n  cd "%s" && python3 scripts/dev.py demo\n' "$INSTALL_DIR"
fi
